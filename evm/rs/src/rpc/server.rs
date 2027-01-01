//! HTTP and WebSocket JSON-RPC transport on a single port (`POST /`, `GET /`, `GET /health`).

use crate::{
    execution::ExecutionRules,
    rpc::{
        error::{RpcError, RpcResult, INTERNAL_ERROR, INVALID_REQUEST, PARSE_ERROR},
        error_response, eth,
        limits::{body_cost, Budget, ClientKey, Exhausted, Held},
        listener::{self, WRITE_STALL},
        metrics::Limit,
        params::check_blobs,
        socket::{self, Socket},
        subscriptions::{self, BytesGuard, Out, Outbox, ReplyGuard, Subscriptions},
        Payload, Request, RpcExtensions, RpcServer, Slot,
    },
};
use axum::{
    body::{Body, Bytes},
    extract::{ConnectInfo, State},
    http::{header, Extensions, HeaderMap, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};
use futures::{future::BoxFuture, Sink, SinkExt as _, Stream, StreamExt as _};
use serde_json::{json, Value};
use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    net::TcpListener,
    sync::{OwnedSemaphorePermit, Semaphore},
};
use tokio_tungstenite::tungstenite::{
    self,
    protocol::{
        frame::{
            coding::{CloseCode, Data, OpCode},
            Frame,
        },
        CloseFrame,
    },
    Message,
};
use tower_http::cors::{AllowOrigin, CorsLayer};

/// Memory for an object that has entries, besides them: a node of a B-tree, which has 11 places.
const OBJECT_BYTES: usize = 11 * (size_of::<String>() + size_of::<Value>()) + 24;
/// Memory for a list that has elements, which has at least 4 places.
const LIST_BYTES: usize = 4 * size_of::<Value>() + 16;
/// Memory for each further entry of an object or a list. A node of a B-tree has at least 5 entries. A
/// list has up to three places for each element while it grows.
const ENTRY_BYTES: usize = OBJECT_BYTES / 5 + 16;
/// Memory for a string besides its bytes: the least that an allocator gives.
const STRING_BYTES: usize = 32;
/// How the names start that serde_json keeps for itself. It takes an object with such a key for
/// something else. With `RawValue`, it parses the string behind the key, which no scan has seen.
const RESERVED: &str = "$serde_json::private::";
/// Longest spelling of a reserved name in quotes. An escape takes six bytes for a character.
const RESERVED_BYTES: usize = 6 * "$serde_json::private::RawValue".len() + 2;

/// Reads the structure of a request before it is parsed. Returns the memory that the parsed values take
/// besides the bytes of their strings. Fails for a batch of more than `max_batch` calls, and for a
/// string that starts like a [`RESERVED`] name.
///
/// Parsed values can take a hundred times the bytes of the request. For example, `{"":0},` has 7 bytes,
/// and is one object with one entry. The typed parameters that are made from the values take at most
/// about as much again.
fn scan(raw: &[u8], max_batch: usize) -> RpcResult<usize> {
    let first = raw.iter().find(|byte| !byte.is_ascii_whitespace());
    let batch = first == Some(&b'[');
    let (mut bytes, mut depth, mut commas) = (0usize, 0usize, 0usize);
    let mut at = 0;
    while let Some(byte) = raw.get(at) {
        at += 1;
        let part = match byte {
            b'"' => {
                let start = at;
                let escaped;
                (at, escaped) = string_end(raw, at);
                if raw[start..].starts_with(RESERVED.as_bytes())
                    || escaped && is_reserved(&raw[start - 1..at])
                {
                    let why = "a string starts with a reserved name";
                    return Err(RpcError::new(INVALID_REQUEST, why));
                }
                STRING_BYTES
            }
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                if *byte == b'{' {
                    OBJECT_BYTES
                } else {
                    LIST_BYTES
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                0
            }
            b',' => {
                if batch && depth == 1 {
                    commas += 1;
                    if commas >= max_batch {
                        let count = commas.saturating_add(1);
                        let why =
                            format!("batch of at least {count} exceeds the limit of {max_batch}");
                        return Err(RpcError::refused(Limit::Batch, why));
                    }
                }
                ENTRY_BYTES
            }
            _ => 0,
        };
        bytes = bytes.saturating_add(part);
    }
    Ok(bytes)
}

/// Whether a string with escapes, in its quotes, starts like a [`RESERVED`] name.
fn is_reserved(quoted: &[u8]) -> bool {
    quoted.len() <= RESERVED_BYTES
        && serde_json::from_slice::<String>(quoted).is_ok_and(|text| text.starts_with(RESERVED))
}

/// Where the string ends whose first byte is at `at`: after its closing quote. Also returns whether it
/// has an escape.
fn string_end(raw: &[u8], mut at: usize) -> (usize, bool) {
    let mut escaped = false;
    while let Some(found) = raw
        .get(at..)
        .and_then(|rest| memchr::memchr2(b'"', b'\\', rest))
    {
        at += found + 1;
        if raw[at - 1] == b'"' {
            return (at, escaped);
        }
        // The byte after a backslash.
        escaped = true;
        at += 1;
    }
    (raw.len(), escaped)
}

fn ws_origin_allowed(headers: &HeaderMap, allowed: &[String]) -> bool {
    if allowed.is_empty() || allowed.iter().any(|origin| origin == "*") {
        return true;
    }
    let Some(raw) = headers.get(header::ORIGIN) else {
        return true;
    };
    let Ok(origin) = raw.to_str() else {
        return false;
    };
    allowed
        .iter()
        .any(|entry| entry.eq_ignore_ascii_case(origin.trim()))
}

fn is_json_content_type(headers: &HeaderMap) -> bool {
    let Some(raw) = headers.get(header::CONTENT_TYPE) else {
        return true;
    };
    let Ok(val) = raw.to_str() else {
        return false;
    };
    let media = val.split(';').next().unwrap_or("").trim();
    media.eq_ignore_ascii_case("application/json")
        || media.eq_ignore_ascii_case("application/json-rpc")
        || (media.len() > 17
            && media[..12].eq_ignore_ascii_case("application/")
            && media[media.len() - 5..].eq_ignore_ascii_case("+json"))
}

const BATCH_CONCURRENCY: usize = 16;
const WS_PENDING: usize = 64;
const CREDIT_WAIT: Duration = Duration::from_millis(50);
const WS_CONNECT_COST: u32 = 5;
const CHUNK: usize = 64 * 1024;
const READ_GRACE: Duration = Duration::from_secs(30);
const MIN_READ_RATE: u64 = 128 * 1024;
const MAX_ID_BYTES: usize = 256;
const WS_WRITE_BATCH: usize = 64;
/// Largest payload of a frame that the server sends.
pub(crate) const FRAGMENT: usize = 64 * 1024;

fn serialize_valid_id(id: &Value) -> Option<Arc<str>> {
    // The parser rounds any other number, so a client could not find its reply.
    let exact = match id {
        Value::Null | Value::String(_) => true,
        Value::Number(number) => number.is_i64() || number.is_u64(),
        Value::Bool(_) | Value::Array(_) | Value::Object(_) => false,
    };
    exact
        .then(|| serde_json::to_string(id).ok())
        .flatten()
        .filter(|s| s.len() <= MAX_ID_BYTES)
        .map(Arc::from)
}

enum ParsedItem {
    Malformed {
        id: Arc<str>,
        error: RpcError,
    },
    Call {
        id: Option<Arc<str>>,
        method: String,
        params: Value,
    },
}

impl ParsedItem {
    fn reply_id(&self) -> Option<Arc<str>> {
        match self {
            Self::Malformed { id, .. } => Some(Arc::clone(id)),
            Self::Call { id, .. } => id.clone(),
        }
    }
}

fn parse_item(item: Value) -> ParsedItem {
    let Value::Object(mut object) = item else {
        return ParsedItem::Malformed {
            id: "null".into(),
            error: RpcError::new(INVALID_REQUEST, "invalid request"),
        };
    };
    let id = match object.remove("id") {
        None => None,
        Some(id_val) => match serialize_valid_id(&id_val) {
            Some(id) => Some(id),
            None => {
                return ParsedItem::Malformed {
                    id: "null".into(),
                    error: RpcError::new(INVALID_REQUEST, "invalid request id"),
                };
            }
        },
    };
    let version_ok = matches!(object.remove("jsonrpc"), Some(Value::String(ref v)) if v == "2.0");
    if !version_ok {
        return ParsedItem::Malformed {
            id: id.unwrap_or_else(|| "null".into()),
            error: RpcError::new(INVALID_REQUEST, "jsonrpc must be \"2.0\""),
        };
    }
    let Some(Value::String(method)) = object.remove("method") else {
        return ParsedItem::Malformed {
            id: id.unwrap_or_else(|| "null".into()),
            error: RpcError::new(INVALID_REQUEST, "missing method"),
        };
    };
    let params = object.remove("params").unwrap_or(Value::Null);
    ParsedItem::Call { id, method, params }
}

struct FramingGuard {
    budget: Arc<Budget>,
    bytes: usize,
}

impl FramingGuard {
    fn take(budget: &Arc<Budget>, bytes: usize) -> Result<Self, Exhausted> {
        budget.take(bytes)?;
        Ok(Self {
            budget: Arc::clone(budget),
            bytes,
        })
    }

    fn adjust(mut self, actual: usize) {
        let excess = self.bytes.saturating_sub(actual);
        if excess > 0 {
            self.budget.give_back(excess);
        }
        self.bytes = 0;
    }
}

impl Drop for FramingGuard {
    fn drop(&mut self) {
        if self.bytes > 0 {
            self.budget.give_back(self.bytes);
        }
    }
}

struct Reply {
    text: String,
    bytes: Option<BytesGuard>,
}

struct Ws {
    outbox: Arc<Outbox>,
    subscriptions: Subscriptions,
}

struct WsCall<'a> {
    ws: &'a Ws,
    permit: Option<OwnedSemaphorePermit>,
}

fn rate_limited() -> RpcError {
    RpcError::refused(Limit::Rate, "rate limit exceeded")
}

fn too_long(max: usize) -> RpcError {
    RpcError::refused(Limit::RequestBytes, format!("request exceeds {max} bytes"))
}

fn deadline_in(timeout: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(timeout)
        .or_else(|| now.checked_add(Duration::from_secs(86_400)))
        .unwrap_or(now)
}

fn drain_timeout(len: usize) -> Duration {
    let seconds = u64::try_from(len)
        .unwrap_or(u64::MAX)
        .checked_div(MIN_READ_RATE)
        .unwrap_or(0);
    READ_GRACE.saturating_add(Duration::from_secs(seconds))
}

/// Memory for a request of `len` bytes, and for the strings in it once it is parsed. See [`scan`] for
/// the rest.
pub(crate) const fn held_for(len: usize) -> usize {
    len.saturating_mul(2)
}

impl<R: ExecutionRules, X: RpcExtensions> RpcServer<R, X> {
    /// Builds the Axum router (`POST /`, `GET /` WebSocket upgrade, `GET /health`).
    ///
    /// Does not start the head task. Without [`Self::start_head_task`], each request looks up the
    /// head in the Store, and WebSocket clients hear only of blocks passed to
    /// [`Self::notify_block`]. With it, wait for [`Self::ready`] before you serve the router.
    ///
    /// Exposed publicly so embedders can mount TLS, auth, or custom middleware layers. When
    /// served outside [`Self::bind`]/[`Self::serve`], the embedder sets connection caps, TCP
    /// idle timeouts and HTTP/2 stream deadlines.
    ///
    /// Serve it with
    /// [`into_make_service_with_connect_info::<SocketAddr>()`](Router::into_make_service_with_connect_info),
    /// or with an extension [`ConnectInfo<SocketAddr>`](ConnectInfo) in each request. It tells the
    /// server the address of the client. Without it, and without `trust_forwarded_for`, nothing is
    /// limited for each client: not the rate, the memory, the simulations, the filters, or the
    /// WebSockets. The log then has a warning.
    pub fn router(&self) -> Router {
        let config = &self.inner.config;
        let origins = if config.cors_origins.is_empty()
            || config.cors_origins.iter().any(|origin| origin == "*")
        {
            AllowOrigin::any()
        } else {
            AllowOrigin::list(
                config
                    .cors_origins
                    .iter()
                    .filter_map(|origin| HeaderValue::from_str(origin).ok()),
            )
        };
        let cors = CorsLayer::new()
            .allow_origin(origins)
            .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
            .allow_headers([header::CONTENT_TYPE, header::AUTHORIZATION])
            .max_age(Duration::from_secs(600));
        Router::new()
            .route("/", post(http::<R, X>).get(websocket::<R, X>))
            .route("/health", get(health::<R, X>))
            .layer(cors)
            .with_state(self.clone())
    }

    /// Waits until the head task knows the head, or that no block is published yet.
    ///
    /// A WebSocket client that subscribes before that could miss blocks, because the server does
    /// not know where the client starts. [`Self::bind`] and [`Self::serve`] wait for this before
    /// they accept a connection. Without the head task, it waits for the first block passed to
    /// [`Self::notify_block`].
    pub async fn ready(&self) {
        self.inner.feed.started().await;
    }

    /// Binds `addr` and returns `(local_addr, server_future)`.
    ///
    /// Also starts the head task. See [`Self::start_head_task`]. The future accepts connections
    /// once the server is [ready](Self::ready). Until then they wait in the listener's backlog,
    /// for as long as the Store does not answer.
    pub async fn bind(
        &self,
        addr: SocketAddr,
    ) -> io::Result<(
        SocketAddr,
        impl Future<Output = io::Result<()>> + Send + 'static,
    )> {
        self.start_head_task();
        let listener = TcpListener::bind(addr).await?;
        let local = listener.local_addr()?;
        let config = &self.inner.config;
        let idle = config
            .idle_timeout
            .max(config.request_timeout.saturating_add(WRITE_STALL));
        let serving = listener::serve(
            listener,
            self.router(),
            Arc::clone(&self.inner.connections),
            Arc::clone(&self.inner.metrics),
            idle,
        );
        let feed = Arc::clone(&self.inner.feed);
        Ok((local, async move {
            feed.started().await;
            tracing::info!(%local, "exoware-evm json-rpc listening (http and ws)");
            serving.await
        }))
    }

    /// Serves HTTP and WebSocket JSON-RPC on `addr` until failure.
    pub async fn serve(self, addr: SocketAddr) -> io::Result<()> {
        let (_, server) = self.bind(addr).await?;
        server.await
    }

    /// Handles a raw JSON-RPC payload (single request or batch) in-process without rate limiting.
    ///
    /// The payload counts against `max_inflight_bytes`, but not for a client.
    pub async fn handle(&self, payload: &[u8]) -> Option<String> {
        let _held = match self.inner.in_flight.hold(None, held_for(payload.len())) {
            Ok(held) => held,
            Err(cause) => return Some(self.refusal(&cause.into())),
        };
        Some(self.answer(payload, None, None).await?.text)
    }

    /// Handles a raw JSON-RPC payload in-process as if it arrived from `ip`.
    pub async fn handle_from(&self, payload: &[u8], ip: IpAddr) -> Option<String> {
        let inner = &self.inner;
        let client = Some(ClientKey::of(ip));
        if !inner.limiter.has_credit(client) {
            return Some(self.refusal(&rate_limited()));
        }
        if payload.len() > inner.config.max_request_bytes {
            let _ = inner.limiter.charge(client, 1);
            return Some(self.refusal(&too_long(inner.config.max_request_bytes)));
        }
        if !inner.limiter.charge(client, body_cost(payload.len())) {
            return Some(self.refusal(&rate_limited()));
        }
        let _held = match inner.in_flight.hold(client, held_for(payload.len())) {
            Ok(held) => held,
            Err(cause) => {
                let _ = inner.limiter.charge(client, 1);
                return Some(self.refusal(&cause.into()));
            }
        };
        Some(self.answer(payload, client, None).await?.text)
    }

    /// Encodes the only answer to a request or a batch that is refused before it is read.
    fn refusal(&self, error: &RpcError) -> String {
        self.inner.metrics.refuse_with(error);
        error_response("null", error)
    }

    fn refuse(&self, status: StatusCode, error: &RpcError) -> Response {
        plain(status, self.refusal(error))
    }

    /// Encodes the only answer to a request or a batch that cannot be served.
    fn whole_error(
        &self,
        budget: &Arc<Budget>,
        client: Option<ClientKey>,
        error: &RpcError,
    ) -> Reply {
        self.inner.metrics.refuse_with(error);
        match budget.encode(r#"{"jsonrpc":"2.0","id":null,"error":"#, error, "}") {
            Ok(text) => Reply {
                text,
                bytes: Some(BytesGuard::budget(Arc::clone(budget))),
            },
            Err(fallback) => {
                self.inner.metrics.refuse_instead(error, &fallback);
                let text = error_response("null", &fallback);
                let bytes = self.inner.in_flight.hold(client, text.len());
                let bytes = bytes.ok().map(BytesGuard::held);
                Reply { text, bytes }
            }
        }
    }

    async fn answer(
        &self,
        payload: impl AsRef<[u8]>,
        client: Option<ClientKey>,
        ws: Option<&mut WsCall<'_>>,
    ) -> Option<Reply> {
        let inner = &self.inner;
        let budget = Budget::new(inner.config.max_response_bytes, &inner.in_flight, client);
        let parsed = scan(payload.as_ref(), inner.config.max_batch)
            .and_then(|bytes| Ok(inner.in_flight.hold(client, bytes)?));
        // Held until the answer is ready. A batch keeps the values of a call until the call starts.
        let _parsed = match parsed {
            Ok(held) => held,
            Err(err) => {
                drop(payload);
                let err = if inner.limiter.charge(client, 1) {
                    err
                } else {
                    rate_limited()
                };
                return Some(self.whole_error(&budget, client, &err));
            }
        };
        let value = match serde_json::from_slice(payload.as_ref()) {
            Ok(value) => value,
            Err(err) => {
                drop(payload);
                let err = if inner.limiter.charge(client, 1) {
                    RpcError::new(PARSE_ERROR, format!("parse error: {err}"))
                } else {
                    rate_limited()
                };
                return Some(self.whole_error(&budget, client, &err));
            }
        };
        drop(payload);
        let shared = Request::new(
            client,
            deadline_in(inner.config.request_timeout),
            Arc::clone(&budget),
        );
        match value {
            Value::Array(items) if items.is_empty() => {
                let err = if inner.limiter.charge(client, 1) {
                    RpcError::new(INVALID_REQUEST, "empty batch")
                } else {
                    rate_limited()
                };
                Some(self.whole_error(&budget, client, &err))
            }
            Value::Array(items) if items.len() > inner.config.max_batch => {
                let err = if inner.limiter.charge(client, 1) {
                    RpcError::refused(
                        Limit::Batch,
                        format!(
                            "batch of {} exceeds the limit of {}",
                            items.len(),
                            inner.config.max_batch
                        ),
                    )
                } else {
                    rate_limited()
                };
                Some(self.whole_error(&budget, client, &err))
            }
            Value::Array(items) => match self.batch(items, &shared).await {
                Ok(text) => text.map(|text| Reply {
                    text,
                    bytes: Some(BytesGuard::budget(budget)),
                }),
                Err(cause) => {
                    let _ = inner.limiter.charge(client, 1);
                    Some(self.whole_error(&budget, client, &cause.into()))
                }
            },
            item @ (Value::Null
            | Value::Bool(_)
            | Value::Number(_)
            | Value::String(_)
            | Value::Object(_)) => {
                let parsed = parse_item(item);
                let (request, slot) = match shared.reserve(parsed.reply_id()) {
                    Ok(prepared) => prepared,
                    Err(cause) => {
                        let _ = inner.limiter.charge(client, 1);
                        return Some(self.whole_error(&budget, client, &cause.into()));
                    }
                };
                let text = Box::pin(self.handle_one(parsed, request, slot, ws)).await;
                text.map(|text| Reply {
                    text,
                    bytes: Some(BytesGuard::budget(budget)),
                })
            }
        }
    }

    async fn batch(
        &self,
        items: Vec<Value>,
        shared: &Request,
    ) -> Result<Option<String>, Exhausted> {
        let batched = shared.clone();
        let parsed: Vec<ParsedItem> = items.into_iter().map(parse_item).collect();
        let reply_count = parsed
            .iter()
            .filter(|item| item.reply_id().is_some())
            .count();
        let framing = if reply_count == 0 {
            0
        } else {
            reply_count.saturating_add(1)
        };
        let framing_guard = FramingGuard::take(&batched.budget, framing)?;
        let mut prepared = Vec::with_capacity(parsed.len());
        for item in parsed {
            let (request, slot) = batched.reserve(item.reply_id())?;
            prepared.push((item, request, slot));
        }
        let responses: Vec<Option<String>> = futures::stream::iter(prepared)
            .map(
                |(item, request, slot)| -> futures::future::BoxFuture<'_, Option<String>> {
                    Box::pin(self.handle_one(item, request, slot, None))
                },
            )
            .buffered(BATCH_CONCURRENCY)
            .collect()
            .await;
        let count = responses.iter().flatten().count();
        if count == 0 {
            framing_guard.adjust(0);
            return Ok(None);
        }
        let actual_framing = count.saturating_add(1);
        let total = responses
            .iter()
            .flatten()
            .map(String::len)
            .fold(0usize, usize::saturating_add);
        let mut out = String::with_capacity(total.saturating_add(actual_framing));
        out.push('[');
        for response in responses.into_iter().flatten() {
            if out.len() > 1 {
                out.push(',');
            }
            out.push_str(&response);
        }
        out.push(']');
        framing_guard.adjust(actual_framing);
        Ok(Some(out))
    }

    async fn handle_one(
        &self,
        item: ParsedItem,
        request: Request,
        _slot: Slot,
        ws: Option<&mut WsCall<'_>>,
    ) -> Option<String> {
        let inner = &self.inner;
        let method = match &item {
            ParsedItem::Call { method, .. } => Some(method.as_str()),
            ParsedItem::Malformed { .. } => None,
        };
        let known = method.filter(|method| inner.serves(method));
        let cost = known.map_or(1, |method| inner.method_cost(method));
        if !inner.limiter.charge(request.client, cost) {
            inner.metrics.refuse(Limit::Rate);
            return (!request.is_notification())
                .then(|| self.item_error(&request, &rate_limited()));
        }
        let served = inner.metrics.serve(known, &request.store_requests);
        let (id, method, params) = match item {
            ParsedItem::Call { id, method, params } => (id, method, params),
            ParsedItem::Malformed { error, .. } => return Some(self.item_error(&request, &error)),
        };
        match self.dispatch(&request, &method, params, ws).await? {
            Ok(Payload(text)) if id.is_none() => {
                request.budget.give_back(text.len());
                None
            }
            Ok(Payload(text)) => Some(text),
            Err(err) => {
                if err.code == INTERNAL_ERROR || err.detail.is_some() {
                    let detail = err.detail.as_deref().unwrap_or_default();
                    tracing::warn!(%method, code = err.code, error = %err.message, detail, "rpc request failed");
                }
                served.end_with(&err);
                id.is_some().then(|| self.item_error(&request, &err))
            }
        }
    }

    /// Encodes the answer `error` to one request, or the refusal if there is no room for it.
    fn item_error(&self, request: &Request, error: &RpcError) -> String {
        let (text, refusal) = request.error(error);
        if let Some(refusal) = refusal {
            self.inner.metrics.refuse_instead(error, &refusal);
        }
        text
    }

    async fn dispatch(
        &self,
        request: &Request,
        method: &str,
        params: Value,
        ws: Option<&mut WsCall<'_>>,
    ) -> Option<RpcResult<Payload>> {
        if !self.inner.serves(method) {
            return Some(Err(RpcError::method_not_found(method)));
        }
        let result = match (ws, method) {
            (Some(_), "eth_subscribe") if request.is_notification() => return None,
            (Some(call), "eth_subscribe") => Err(subscriptions::subscribe(
                self,
                request,
                params,
                &call.ws.outbox,
                &call.ws.subscriptions,
                &mut call.permit,
            )
            .await
            .err()?),
            (Some(call), "eth_unsubscribe") => {
                subscriptions::unsubscribe(params, &call.ws.subscriptions)
                    .await
                    .and_then(|removed| request.result(&removed))
            }
            _ => {
                let custom = self.inner.custom_methods.get(method);
                let checked = match method {
                    "eth_call" | "eth_estimateGas" | "eth_createAccessList" | "debug_traceCall" => {
                        check_blobs(&params[0])
                    }
                    "eth_simulateV1" if custom.is_some() => params[0]["blockStateCalls"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .flat_map(|block| block["calls"].as_array().into_iter().flatten())
                        .try_for_each(check_blobs),
                    _ => Ok(()),
                };
                if let Err(err) = checked {
                    return Some(Err(err));
                }
                let fut: BoxFuture<'_, RpcResult<Payload>> = if let Some(entry) = custom {
                    let ctx =
                        crate::rpc::MethodContext::new(Arc::clone(&self.inner), request.clone());
                    (entry.handler)(ctx, params)
                } else {
                    Box::pin(eth::call(&self.inner, request, method, params))
                };
                request.within_deadline(fut).await
            }
        };
        let late = |err: &RpcError| {
            err.code == INTERNAL_ERROR && err.data.is_none() && Instant::now() >= request.deadline
        };
        Some(result.map_err(|err| {
            if late(&err) {
                RpcError::timed_out()
            } else {
                err
            }
        }))
    }

    fn client_opt(&self, headers: &HeaderMap, extensions: &Extensions) -> Option<ClientKey> {
        let trust = self.inner.config.trust_forwarded_for;
        let peer = extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|info| info.0);
        let ip = client_ip_opt(headers, peer, trust);
        if ip.is_none() {
            self.inner.no_address.call_once(|| {
                tracing::warn!(
                    "a request came without the address of its client, so no limit applies to each client: serve the router with ConnectInfo<SocketAddr>"
                );
            });
        }
        ip.map(ClientKey::of)
    }
}

fn plain(status: StatusCode, text: String) -> Response {
    (status, [(header::CONTENT_TYPE, "application/json")], text).into_response()
}

// Keep the charge with the allocation, including slices still queued by the transport.
impl AsRef<[u8]> for Reply {
    fn as_ref(&self) -> &[u8] {
        self.text.as_bytes()
    }
}

struct Chunks {
    rest: Bytes,
    expires: Instant,
    http2: bool,
}

impl Stream for Chunks {
    type Item = io::Result<Bytes>;

    fn poll_next(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.rest.is_empty() {
            return Poll::Ready(None);
        }
        if Instant::now() >= self.expires {
            self.rest.clear();
            let slow = io::Error::new(io::ErrorKind::TimedOut, "the response was read too slowly");
            return Poll::Ready(Some(Err(slow)));
        }

        // Hyper queues a whole chunk with one byte of credit. Leave the last byte for
        // another poll so the stream task stays alive until the peer grants enough credit.
        let len = (self.rest.len() - usize::from(self.http2)).clamp(1, CHUNK);
        Poll::Ready(Some(Ok(self.rest.split_to(len))))
    }
}

impl IntoResponse for Reply {
    fn into_response(self) -> Response {
        if self.bytes.is_none() {
            return plain(StatusCode::OK, self.text);
        }
        let len = self.text.len();
        let expires = deadline_in(drain_timeout(len));
        let body = Body::from_stream(Chunks {
            rest: Bytes::from_owner(self),
            expires,
            http2: listener::arm_stream(expires.into()),
        });
        let mut response = Response::new(body);
        let headers = response.headers_mut();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
        response
    }
}

async fn http<R: ExecutionRules, X: RpcExtensions>(
    State(rpc): State<RpcServer<R, X>>,
    request: axum::extract::Request,
) -> Response {
    let inner = &rpc.inner;
    let client = rpc.client_opt(request.headers(), request.extensions());
    if !inner.limiter.has_credit(client) {
        return rpc.refuse(StatusCode::TOO_MANY_REQUESTS, &rate_limited());
    }
    if !is_json_content_type(request.headers()) {
        let _ = inner.limiter.charge(client, 1);
        return rpc.refuse(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            &RpcError::new(INVALID_REQUEST, "Content-Type must be application/json"),
        );
    }
    let max = inner.config.max_request_bytes;
    let too_large = || rpc.refuse(StatusCode::PAYLOAD_TOO_LARGE, &too_long(max));
    let declared = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok());
    if declared.is_some_and(|len| len > max) {
        let _ = inner.limiter.charge(client, 1);
        return too_large();
    }
    let mut held = match inner.in_flight.hold(client, 0) {
        Ok(held) => held,
        Err(cause) => {
            let _ = inner.limiter.charge(client, 1);
            return rpc.refuse(StatusCode::TOO_MANY_REQUESTS, &cause.into());
        }
    };
    let arrives_by = deadline_in(inner.config.request_timeout);
    let mut stream = request.into_body().into_data_stream();
    let mut buf = Vec::with_capacity(declared.unwrap_or(0).min(64 * 1024));
    let body = loop {
        match tokio::time::timeout_at(arrives_by.into(), stream.next()).await {
            Ok(Some(Ok(chunk))) => {
                if buf.len().saturating_add(chunk.len()) > max {
                    let _ = inner.limiter.charge(client, body_cost(buf.len()).max(1));
                    return too_large();
                }
                if let Err(cause) = held.grow(held_for(chunk.len())) {
                    let _ = inner.limiter.charge(client, body_cost(buf.len()).max(1));
                    return rpc.refuse(StatusCode::TOO_MANY_REQUESTS, &cause.into());
                }
                buf.extend_from_slice(&chunk);
            }
            Ok(Some(Err(_))) => {
                let _ = inner.limiter.charge(client, body_cost(buf.len()).max(1));
                // The body could not be read to its end. No limit has refused it.
                let text = error_response("null", &too_long(max));
                return plain(StatusCode::PAYLOAD_TOO_LARGE, text);
            }
            Ok(None) => break Bytes::from(buf),
            Err(_) => {
                let _ = inner.limiter.charge(client, body_cost(buf.len()).max(1));
                return rpc.refuse(StatusCode::REQUEST_TIMEOUT, &RpcError::timed_out());
            }
        }
    };
    if !inner.limiter.charge(client, body_cost(body.len())) {
        return rpc.refuse(StatusCode::TOO_MANY_REQUESTS, &rate_limited());
    }
    let reply = rpc.answer(body, client, None).await;
    drop(held);
    reply.map_or_else(
        || StatusCode::NO_CONTENT.into_response(),
        Reply::into_response,
    )
}

const HEALTH_CACHE_TTL: Duration = Duration::from_secs(1);

/// A held head is stale if it neither moved nor was confirmed by the Store for this many polls.
const STALE_POLLS: u32 = 3;
/// A held head that moved or was confirmed more recently than this is never stale.
const MIN_STALE: Duration = Duration::from_secs(10);

/// Reports the head, and how long ago it last moved or the Store last had no newer one.
///
/// Fails if the Store cannot be asked, or the held head neither moved nor was confirmed for a
/// while.
async fn health<R: ExecutionRules, X: RpcExtensions>(
    State(rpc): State<RpcServer<R, X>>,
) -> Response {
    let report = |status, head: Option<u64>, age: Duration| {
        let body = json!({ "head": head, "confirmed_ms_ago": age.as_millis() as u64 });
        plain(status, body.to_string())
    };
    let inner = &rpc.inner;
    if let Some((head, confirmed)) = inner.reader.memory().confirmed() {
        let age = confirmed.elapsed();
        let polls = inner.config.head_poll_interval.saturating_mul(STALE_POLLS);
        let status = if age > polls.max(MIN_STALE) {
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::OK
        };
        return report(status, Some(head.number), age);
    }

    // No head is held, so ask the Store, but not for every call.
    let now = Instant::now();
    if let Some((at, head)) = *inner.health_cache.lock() {
        let age = now.saturating_duration_since(at);
        if age < HEALTH_CACHE_TTL {
            return report(StatusCode::OK, head, age);
        }
    }
    match inner.reader.cursor().await {
        Ok(head) => {
            *inner.health_cache.lock() = Some((now, head));
            report(StatusCode::OK, head, Duration::ZERO)
        }
        Err(_) => plain(
            StatusCode::SERVICE_UNAVAILABLE,
            r#"{"error":"store unavailable"}"#.to_owned(),
        ),
    }
}

async fn websocket<R: ExecutionRules, X: RpcExtensions>(
    State(rpc): State<RpcServer<R, X>>,
    mut request: axum::extract::Request,
) -> Response {
    let (response, upgrade) = match socket::handshake(&mut request) {
        Ok(accepted) => accepted,
        Err(refusal) => return refusal,
    };
    let inner = &rpc.inner;
    let headers = request.headers();
    if !ws_origin_allowed(headers, &inner.config.cors_origins) {
        return rpc.refuse(
            StatusCode::FORBIDDEN,
            &RpcError::server("WebSocket origin not allowed"),
        );
    }
    let client = rpc.client_opt(headers, request.extensions());
    if !inner.limiter.charge(client, WS_CONNECT_COST) {
        return rpc.refuse(StatusCode::TOO_MANY_REQUESTS, &rate_limited());
    }
    let Ok(slot) = inner.websockets.hold(client, 1) else {
        return rpc.refuse(
            StatusCode::TOO_MANY_REQUESTS,
            &RpcError::refused(Limit::WebSockets, "too many WebSocket connections"),
        );
    };
    let held = match inner.in_flight.hold(client, 0) {
        Ok(held) => held,
        Err(cause) => return rpc.refuse(StatusCode::TOO_MANY_REQUESTS, &cause.into()),
    };
    tokio::spawn(async move {
        let config = &rpc.inner.config;
        let (max, timeout) = (config.max_request_bytes, config.request_timeout);
        if let Ok(upgraded) = upgrade.await {
            let socket = socket::open(upgraded, max, held, timeout).await;
            connection(rpc, socket, client, slot).await;
        }
    });
    response
}

async fn connection<R: ExecutionRules, X: RpcExtensions>(
    rpc: RpcServer<R, X>,
    socket: Socket,
    client: Option<ClientKey>,
    slot: Held,
) {
    let config = &rpc.inner.config;
    let (sink, mut stream) = socket.split();
    let ws = Arc::new(Ws {
        outbox: Arc::new(Outbox::new(config.ws_buffer_bytes)),
        subscriptions: Arc::default(),
    });
    let mut writer = tokio::spawn(write(sink, Arc::clone(&ws.outbox), config.ws_ping_interval));
    let pending = Arc::new(Semaphore::new(WS_PENDING));
    let mut requests = tokio::task::JoinSet::new();
    while let Some((permit, payload)) =
        next_message(&rpc, &ws.outbox, &pending, &mut stream, client).await
    {
        while requests.try_join_next().is_some() {}
        // Held here and not in the task, which may start later than the next message is read.
        let held = rpc.inner.in_flight.hold(client, held_for(payload.len()));
        let payload = held.map(|held| (held, payload));
        let (rpc, ws) = (rpc.clone(), Arc::clone(&ws));
        requests.spawn(async move {
            ws_message(&rpc, payload, client, &ws, permit).await;
        });
    }
    ws.outbox.close();
    requests.abort_all();
    while requests.join_next().await.is_some() {}
    for (_, subscription) in ws.subscriptions.lock().drain() {
        subscription.abort();
    }
    if tokio::time::timeout(Duration::from_secs(2), &mut writer)
        .await
        .is_err()
    {
        writer.abort();
        let _ = writer.await;
    }
    drop(slot);
}

/// The next message, with its permit. Waits first until the client may send one. It does not wait again
/// after a control frame, because a message can be under way, or here already.
async fn next_message<R: ExecutionRules, X: RpcExtensions>(
    rpc: &RpcServer<R, X>,
    outbox: &Outbox,
    pending: &Arc<Semaphore>,
    stream: &mut (impl Stream<Item = Result<Message, tungstenite::Error>> + Unpin),
    client: Option<ClientKey>,
) -> Option<(OwnedSemaphorePermit, Bytes)> {
    let turn = async {
        let permit = Arc::clone(pending).acquire_owned().await.ok()?;
        while !rpc.inner.limiter.has_credit(client) {
            tokio::time::sleep(CREDIT_WAIT).await;
        }
        if !outbox.wait_for_space().await {
            return None;
        }
        Some(permit)
    };
    let permit = tokio::select! {
        permit = turn => permit,
        () = outbox.closed() => None,
    }?;
    loop {
        let next = tokio::select! {
            next = tokio::time::timeout(rpc.inner.config.idle_timeout, stream.next()) => next,
            () = outbox.closed() => return None,
        };

        // The reader owns one permit. Other requests and writes have their own deadlines.
        if next.is_err()
            && !rpc.inner.config.idle_timeout.is_zero()
            && (pending.available_permits() < WS_PENDING - 1 || outbox.is_flushing())
        {
            continue;
        }
        let Ok(Some(Ok(message))) = next else {
            tracing::debug!(?client, "websocket closed, idle or failed");
            return None;
        };
        match message {
            Message::Text(text) => return Some((permit, Bytes::from(text))),
            Message::Binary(bytes) => return Some((permit, bytes)),
            Message::Close(_) => return None,
            Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => {}
        }
    }
}

async fn write(
    mut sink: impl Sink<Message, Error = tungstenite::Error> + Unpin,
    outbox: Arc<Outbox>,
    ping: Duration,
) {
    let mut pings = tokio::time::interval(ping.max(Duration::from_secs(1)));
    pings.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    pings.tick().await;
    let mut guards = Vec::new();
    loop {
        guards.clear();
        let mut flushing = outbox.flushing();
        let first = tokio::select! {
            out = outbox.next_for_write(&mut flushing) => match out {
                Some(out) => out_to_message(out, &mut guards),
                None => break,
            },
            _ = pings.tick() => Message::Ping(Bytes::new()),
        };
        let mut messages = vec![first];
        for _ in 1..WS_WRITE_BATCH {
            let Some(out) = outbox.try_next_for_write(&mut flushing) else {
                break;
            };
            messages.push(out_to_message(out, &mut guards));
        }
        let limit = drain_timeout(flushing.total_bytes());
        let result = tokio::time::timeout(limit, send_batch(&mut sink, messages)).await;
        drop(flushing);
        guards.clear();
        if !matches!(result, Ok(Ok(()))) {
            break;
        }
    }
    if let Some(reason) = outbox.close_reason() {
        let frame = CloseFrame {
            code: CloseCode::Policy,
            reason: reason.into(),
        };
        let _ = tokio::time::timeout(
            Duration::from_secs(1),
            sink.send(Message::Close(Some(frame))),
        )
        .await;
    }
    outbox.close();
    let _ = tokio::time::timeout(Duration::from_secs(1), sink.close()).await;
}

/// Sends messages, each text in frames of at most [`FRAGMENT`] bytes. The WebSocket library copies a
/// frame into a buffer of the connection, which never shrinks. It takes the next one only when the
/// client has left room for it.
async fn send_batch(
    sink: &mut (impl Sink<Message, Error = tungstenite::Error> + Unpin),
    messages: Vec<Message>,
) -> Result<(), tungstenite::Error> {
    // The buffer may be full of pongs, and a frame that finds no room ends the connection.
    sink.flush().await?;
    for message in messages {
        let Message::Text(text) = message else {
            sink.feed(message).await?;
            continue;
        };
        let mut rest = Bytes::from(text);
        let mut opcode = Data::Text;
        loop {
            let part = rest.split_to(rest.len().min(FRAGMENT));
            let last = rest.is_empty();
            let frame = Frame::message(part, OpCode::Data(opcode), last);
            sink.feed(Message::Frame(frame)).await?;
            if last {
                break;
            }
            opcode = Data::Continue;
        }
    }
    sink.flush().await
}

fn out_to_message(out: Out, guards: &mut Vec<ReplyGuard>) -> Message {
    match out {
        Out::Response(text, guard) => {
            guards.push(guard);
            Message::Text(text.into())
        }
        notification @ Out::Notification(..) => Message::Text(notification.into_text().into()),
    }
}

/// Answers a message, which is held already, or refuses one that was not.
async fn ws_message<R: ExecutionRules, X: RpcExtensions>(
    rpc: &RpcServer<R, X>,
    payload: Result<(Held, Bytes), Exhausted>,
    client: Option<ClientKey>,
    ws: &Ws,
    permit: OwnedSemaphorePermit,
) {
    let inner = &rpc.inner;
    let (held, payload) = match payload {
        Ok(held) => held,
        Err(cause) => {
            let _ = inner.limiter.charge(client, 1);
            let text = rpc.refusal(&cause.into());
            let bytes = inner
                .in_flight
                .hold(client, text.len())
                .ok()
                .map(BytesGuard::held);
            ws.outbox
                .respond_wait(text, ReplyGuard::new(bytes, Some(permit)))
                .await;
            return;
        }
    };
    if !inner.limiter.charge(client, body_cost(payload.len())) {
        drop(payload);
        drop(held);
        let text = rpc.refusal(&rate_limited());
        let bytes = inner
            .in_flight
            .hold(client, text.len())
            .ok()
            .map(BytesGuard::held);
        ws.outbox
            .respond_wait(text, ReplyGuard::new(bytes, Some(permit)))
            .await;
        return;
    }
    let mut call = WsCall {
        ws,
        permit: Some(permit),
    };
    let reply = rpc.answer(payload, client, Some(&mut call)).await;
    drop(held);
    if let Some(reply) = reply {
        let guard = ReplyGuard::new(reply.bytes, call.permit.take());
        ws.outbox.respond_wait(reply.text, guard).await;
    }
}

fn client_ip_opt(
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    trust_forwarded_for: bool,
) -> Option<IpAddr> {
    if trust_forwarded_for {
        if let Some(forwarded) = headers
            .get_all("x-forwarded-for")
            .iter()
            .next_back()
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.rsplit(',').next())
            .and_then(|last| last.trim().parse().ok())
        {
            return Some(forwarded);
        }
    }
    peer.map(|addr| addr.ip())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        rpc::{tests::server, RpcConfig},
        StandardEvmRules,
    };
    use alloy_primitives::{hex, keccak256};
    use parking_lot::Mutex;
    use std::future::IntoFuture as _;
    use tokio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _},
        net::TcpStream,
    };
    use tokio_tungstenite::{
        connect_async,
        tungstenite::protocol::{frame::FrameHeader, Role},
        MaybeTlsStream, WebSocketStream,
    };

    type Client = WebSocketStream<MaybeTlsStream<TcpStream>>;

    /// Fails after a time that only a broken test takes.
    async fn soon<T>(what: &str, wait: impl Future<Output = T>) -> T {
        let result = tokio::time::timeout(Duration::from_secs(20), wait).await;
        result.unwrap_or_else(|_| panic!("timed out: {what}"))
    }

    /// Mounts the router of `server` in a plain server, which tells it the addresses of clients.
    async fn mount(server: &RpcServer<StandardEvmRules>) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let router = server.router();
        let router = router.into_make_service_with_connect_info::<SocketAddr>();
        tokio::spawn(axum::serve(listener, router).into_future());
        address
    }

    async fn connect(address: SocketAddr) -> Client {
        connect_async(format!("ws://{address}")).await.unwrap().0
    }

    /// The next reply. `None` if the server closed the connection.
    async fn reply(client: &mut Client) -> Option<Value> {
        loop {
            match client.next().await {
                Some(Ok(Message::Text(text))) => return serde_json::from_str(&text).ok(),
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                _ => return None,
            }
        }
    }

    /// Waits until `server` holds `bytes`, or nothing.
    async fn until_held(server: &RpcServer<StandardEvmRules>, bytes: usize) {
        let held = async {
            loop {
                let used = server.inner.in_flight.used();
                if used >= bytes && (bytes > 0 || used == 0) {
                    break;
                }
                tokio::task::yield_now().await;
            }
        };
        soon(&format!("{bytes} bytes are held"), held).await;
    }

    /// A request of `len` bytes, and the result of it, which depends on nearly each of them.
    fn hash_request(len: usize) -> (String, Value) {
        let request = |data: &str| {
            format!(r#"{{"jsonrpc":"2.0","id":1,"method":"web3_sha3","params":["0x{data}"]}}"#)
        };
        let data = len.saturating_sub(request("").len()) / 2;
        let data: Vec<u8> = (0..data).map(|at| (at % 251) as u8).collect();
        let mut request = request(&hex::encode(&data));
        request.push_str(&" ".repeat(len - request.len()));
        (request, json!(keccak256(&data)))
    }

    fn fragment(payload: &[u8], opcode: Data, last: bool) -> Message {
        let payload = Bytes::copy_from_slice(payload);
        Message::Frame(Frame::message(payload, OpCode::Data(opcode), last))
    }

    /// The first bytes of a frame with a text of `len` bytes, up to those of `part`.
    async fn send_part(client: &mut Client, len: usize, part: &[u8]) {
        let head = FrameHeader {
            opcode: OpCode::Data(Data::Text),
            // It changes nothing.
            mask: Some([0; 4]),
            ..FrameHeader::default()
        };
        let mut bytes = Vec::new();
        head.format(len as u64, &mut bytes).unwrap();
        bytes.extend_from_slice(part);
        client.get_mut().write_all(&bytes).await.unwrap();
    }

    #[test]
    fn a_scan_counts_the_calls_of_a_batch() {
        assert!(scan(br#"{"jsonrpc":"2.0"}"#, 2).is_ok());
        assert!(scan(b"[{},{}]", 2).is_ok());
        for batch in ["[{},{},{}]", " \n[1,2,3,4]"] {
            let refusal = scan(batch.as_bytes(), 2).unwrap_err();
            assert!(refusal.message.contains("at least 3 "), "{refusal}");
        }
        // Commas in strings, lists, and objects are in no batch.
        assert!(scan(br#"[{"a":"1,2,3","b":[1,2,3]},{"c":4}]"#, 2).is_ok());
        assert!(scan(br#"{"a":[1,2,3]}"#, 2).is_ok());
    }

    /// What is in a string has no structure, and an escaped quote does not end it.
    #[test]
    fn a_scan_passes_over_strings() {
        let plain = scan(br#"["a","b"]"#, 9).unwrap();
        for text in [
            r#"["[{,:","b"]"#,
            r#"["\",[","b"]"#,
            r#"["\\","b"]"#,
            r#"["\\\",{","\\\\"]"#,
            r#"["a","unfinished,[{"#,
            r#"["a","unfinished\"#,
        ] {
            assert_eq!(scan(text.as_bytes(), 9).unwrap(), plain, "{text}");
        }
        assert!(scan(br#"["a","b","c"]"#, 9).unwrap() > plain);
    }

    #[tokio::test]
    async fn ids_come_back_exactly_or_are_refused() {
        let server = server(RpcConfig::default());
        let ask = async |id: &str| {
            let request = format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"eth_chainId"}}"#);
            server.handle(request.as_bytes()).await.unwrap()
        };
        for id in [
            "0",
            "-9223372036854775808",
            "18446744073709551615",
            r#""18446744073709551616""#,
            "null",
        ] {
            let expected = format!(r#"{{"jsonrpc":"2.0","id":{id},"result":"0x1"}}"#);
            assert_eq!(ask(id).await, expected);
        }
        for id in ["18446744073709551616", "-9223372036854775809", "1.5", "1e2"] {
            let reply: Value = serde_json::from_str(&ask(id).await).unwrap();
            assert_eq!(reply["error"]["code"], INVALID_REQUEST, "{id}: {reply}");
            assert_eq!(reply["id"], Value::Null, "{id}: {reply}");
        }
    }

    /// A single queued byte keeps the full reply alive after the body ends.
    #[tokio::test]
    async fn a_slice_keeps_the_reply_charged() {
        let server = server(RpcConfig::default());
        let request = br#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId"}"#;
        let reply = server.answer(request, None, None).await.unwrap();
        let len = reply.text.len();
        let mut body = reply.into_response().into_body().into_data_stream();
        let tail = body.next().await.unwrap().unwrap().slice(len - 1..);
        assert!(body.next().await.is_none());
        drop(body);
        assert_eq!(server.inner.in_flight.used(), len);
        drop(tail);
        assert_eq!(server.inner.in_flight.used(), 0);
    }

    /// A blocked HTTP/2 reply stays charged until its stream expires. The connection stays usable.
    #[tokio::test]
    async fn a_blocked_http2_reply_expires() {
        use http_body_util::{BodyExt as _, Full};
        use hyper_util::rt::{TokioExecutor, TokioIo};

        // Advancing Tokio's clock leaves the request clock behind by one drain timeout.
        let server = server(RpcConfig {
            request_timeout: READ_GRACE * 2,
            ..RpcConfig::default()
        });
        server.notify_block(&crate::recent::tests::prepared_with(0, 0, vec![]).1, 1);
        let (addr, serve) = server.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        tokio::spawn(serve);
        let post = |body: &'static str| {
            http::Request::post(format!("http://{addr}/"))
                .body(Full::new(Bytes::from_static(body.as_bytes())))
                .unwrap()
        };

        // With one byte of credit Hyper can already have queued the last chunk.
        let mut blocked = Vec::new();
        for window in [1, 0] {
            let io = TokioIo::new(TcpStream::connect(addr).await.unwrap());
            let (mut client, connection) =
                hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                    .initial_stream_window_size(window)
                    .handshake(io)
                    .await
                    .unwrap();
            tokio::spawn(connection);
            let before = server.inner.in_flight.used();
            let request = post(r#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId"}"#);
            let reply = client.send_request(request).await.unwrap();
            assert_eq!(reply.status(), StatusCode::OK);
            assert!(server.inner.in_flight.used() > before, "window {window}");
            blocked.push((client, reply));
        }

        // Both streams expire without the clients reading another byte.
        tokio::time::pause();
        tokio::time::advance(READ_GRACE + Duration::from_secs(1)).await;
        tokio::time::resume();
        until_held(&server, 0).await;
        for (mut client, reply) in blocked {
            assert!(soon("stream reset", reply.into_body().collect())
                .await
                .is_err());

            // A notification needs no DATA credit.
            let request = post(r#"{"jsonrpc":"2.0","method":"eth_chainId"}"#);
            let reply = client.send_request(request).await.unwrap();
            assert_eq!(reply.status(), StatusCode::NO_CONTENT);
        }
    }

    /// The server that the router is mounted in tells it who its clients are.
    #[tokio::test]
    async fn a_mounted_router_limits_each_client() {
        let server = server(RpcConfig {
            max_websockets_per_client: 1,
            ..RpcConfig::default()
        });
        let address = mount(&server).await;
        let _open = connect(address).await;
        let second = connect_async(format!("ws://{address}")).await;
        let Err(tungstenite::Error::Http(refusal)) = second else {
            panic!("the client has two sockets");
        };
        assert_eq!(refusal.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(!server.inner.no_address.is_completed());
    }

    /// The log says once that clients have no address.
    #[tokio::test]
    async fn a_router_without_addresses_warns_once() {
        #[derive(Clone, Default)]
        struct Log(Arc<Mutex<Vec<u8>>>);

        impl io::Write for Log {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0.lock().extend_from_slice(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let log = Log::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_writer(move || writer.clone())
            .finish();
        let _logs = tracing::subscriber::set_default(subscriber);
        let server = server(RpcConfig::default());
        for _ in 0..3 {
            server.client_opt(&HeaderMap::new(), &Extensions::new());
        }
        let log = String::from_utf8(log.0.lock().clone()).unwrap();
        assert_eq!(log.matches("ConnectInfo<SocketAddr>").count(), 1, "{log}");
    }

    #[tokio::test]
    async fn a_plain_request_is_no_handshake() {
        let address = mount(&server(RpcConfig::default())).await;
        let reply = reqwest::get(format!("http://{address}")).await.unwrap();
        assert_eq!(reply.status(), StatusCode::BAD_REQUEST);
    }

    /// Messages arrive as they were sent, however they are cut into frames.
    #[tokio::test]
    async fn messages_arrive_in_any_frames() {
        let server = server(RpcConfig {
            rate_limit_per_sec: 0,
            ..RpcConfig::default()
        });
        let mut client = connect(mount(&server).await).await;
        const PIECE: usize = 16 * 1024;
        for len in [100, PIECE - 1, PIECE, PIECE + 1, 2 * PIECE, 5 * PIECE + 3] {
            let (request, hash) = hash_request(len);
            let bytes = request.as_bytes();
            let (first, rest) = bytes.split_at(len / 3);
            let ping = || Message::Ping(Bytes::from_static(b"between"));
            for frames in [
                vec![Message::text(request.clone())],
                vec![Message::binary(bytes.to_vec())],
                vec![
                    fragment(first, Data::Text, false),
                    ping(),
                    fragment(rest, Data::Continue, true),
                ],
                vec![
                    fragment(b"", Data::Text, false),
                    fragment(first, Data::Continue, false),
                    fragment(rest, Data::Continue, false),
                    ping(),
                    fragment(b"", Data::Continue, true),
                ],
            ] {
                let what = format!("{len} bytes in {} frames", frames.len());
                for frame in frames {
                    client.send(frame).await.unwrap();
                }
                let reply = soon(&what, reply(&mut client)).await;
                assert_eq!(reply.expect(&what)["result"], hash, "{what}");
            }
        }
    }

    /// What has arrived of a message counts, and nothing does once it is answered.
    #[tokio::test]
    async fn unfinished_messages_are_held() {
        const LEN: usize = 200_000;
        let server = server(RpcConfig::default());
        let used = || server.inner.in_flight.used();
        let mut client = connect(mount(&server).await).await;
        let (request, hash) = hash_request(LEN);
        let (first, rest) = request.as_bytes().split_at(LEN / 2);

        for fragmented in [false, true] {
            if fragmented {
                let first = fragment(first, Data::Text, false);
                client.send(first).await.unwrap();
                client.send(Message::Pong(Bytes::new())).await.unwrap();
            } else {
                send_part(&mut client, LEN, first).await;
            }
            until_held(&server, held_for(LEN / 2)).await;
            assert!(used() < held_for(LEN), "more than has arrived: {}", used());
            if fragmented {
                let rest = fragment(rest, Data::Continue, true);
                client.send(rest).await.unwrap();
            } else {
                client.get_mut().write_all(rest).await.unwrap();
            }
            let reply = soon("the reply", reply(&mut client)).await.unwrap();
            assert_eq!(reply["result"], hash);
            until_held(&server, 0).await;
        }

        // A client that goes away leaves nothing.
        send_part(&mut client, LEN, first).await;
        until_held(&server, held_for(LEN / 2)).await;
        drop(client);
        until_held(&server, 0).await;
    }

    /// A message has the time of a request to arrive, whatever else the client sends. A client that is
    /// in no message has no such limit.
    #[tokio::test]
    async fn a_message_must_arrive_in_time() {
        let server = server(RpcConfig {
            request_timeout: Duration::from_millis(200),
            ..RpcConfig::default()
        });
        let address = mount(&server).await;
        let mut quiet = connect(address).await;
        for whole_frames in [false, true] {
            let mut client = connect(address).await;
            if whole_frames {
                let first = fragment(b"{", Data::Text, false);
                client.send(first).await.unwrap();
            } else {
                send_part(&mut client, 100, b"{").await;
            }
            let (mut sink, mut stream) = client.split();
            let pongs = async {
                // Pongs cannot come within a frame.
                while whole_frames && sink.send(Message::Pong(Bytes::new())).await.is_ok() {
                    quiet.send(Message::Pong(Bytes::new())).await.unwrap();
                    tokio::task::yield_now().await;
                }
                std::future::pending::<()>().await;
            };
            let closed = async { while let Some(Ok(_)) = stream.next().await {} };
            let closed = async {
                tokio::select! {
                    () = pongs => {}
                    () = closed => {}
                }
            };
            soon("the connection ends", closed).await;
        }
        let request = r#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId"}"#;
        quiet.send(Message::text(request)).await.unwrap();
        let reply = soon("the reply", reply(&mut quiet)).await.unwrap();
        assert_eq!(reply["result"], "0x1");
    }

    /// Without memory for it, a message is not read. It is once there is some, or the connection ends.
    #[tokio::test]
    async fn a_message_waits_for_memory() {
        let config = RpcConfig {
            request_timeout: Duration::from_secs(1),
            ..RpcConfig::default()
        };
        let all = config.max_inflight_bytes;
        let server = server(config);
        let address = mount(&server).await;
        let (request, hash) = hash_request(100_000);
        let request = Message::text(request);

        let mut client = connect(address).await;
        let taken = server.inner.in_flight.hold(None, all).unwrap();
        client.send(request.clone()).await.unwrap();
        assert!(futures::poll!(Box::pin(reply(&mut client))).is_pending());
        drop(taken);
        let answer = soon("the reply", reply(&mut client)).await.unwrap();
        assert_eq!(answer["result"], hash);
        until_held(&server, 0).await;

        let _taken = server.inner.in_flight.hold(None, all).unwrap();
        client.send(request).await.unwrap();
        assert!(soon("the end", reply(&mut client)).await.is_none());
    }

    /// Waiting for input does not cut off a reply that started after the wait.
    #[tokio::test(start_paused = true)]
    async fn a_writing_socket_is_not_idle() {
        let server = server(RpcConfig::default());
        let outbox = Outbox::new(1_000);
        let pending = Arc::new(Semaphore::new(WS_PENDING));
        let mut stream = futures::stream::pending();
        let read = next_message(&server, &outbox, &pending, &mut stream, None);
        tokio::pin!(read);
        assert!(futures::poll!(&mut read).is_pending());

        // The writer has taken a message but has not flushed it yet.
        assert!(outbox.notify(&Arc::from("id"), &Arc::from("result")).await);
        let mut flushing = outbox.flushing();
        assert!(outbox.try_next_for_write(&mut flushing).is_some());
        tokio::time::advance(server.inner.config.idle_timeout).await;
        assert!(futures::poll!(&mut read).is_pending());
        drop(flushing);
        tokio::time::advance(server.inner.config.idle_timeout).await;
        assert!(matches!(futures::poll!(&mut read), Poll::Ready(None)));
    }

    /// A large reply arrives whole, and the client gets the answer to a ping before its end.
    #[tokio::test]
    async fn a_ping_does_not_wait_for_a_large_reply() {
        let (io, mut client) = tokio::io::duplex(1_000);
        let socket = WebSocketStream::from_raw_socket(io, Role::Server, None).await;
        let (sink, mut stream) = socket.split();
        let outbox = Arc::new(Outbox::new(1_000));
        tokio::spawn(write(sink, Arc::clone(&outbox), Duration::from_secs(30)));
        // Characters of three bytes, which no power of two divides.
        let text = "€".repeat(300_000);
        assert!(
            outbox
                .respond_wait(text.clone(), ReplyGuard::new(None, None))
                .await
        );

        // The ping comes once the reply is under way.
        let first = soon("the first byte", client.read_u8()).await.unwrap();
        let mut client =
            WebSocketStream::from_partially_read(client, vec![first], Role::Client, None).await;
        client
            .send(Message::Ping(Bytes::from_static(b"?")))
            .await
            .unwrap();
        let ping = soon("the ping", stream.next()).await;
        assert!(matches!(ping, Some(Ok(Message::Ping(_)))), "{ping:?}");
        tokio::spawn(async move { while let Some(Ok(_)) = stream.next().await {} });
        let pong = soon("the pong", client.next()).await.unwrap().unwrap();
        assert!(pong.is_pong(), "{} bytes came first", pong.len());
        let reply = soon("the reply", client.next()).await.unwrap().unwrap();
        assert!(reply == Message::text(text), "{} bytes", reply.len());
    }

    /// The rest of a message follows a ping at once. Only the next message waits for its turn.
    #[tokio::test]
    async fn a_ping_does_not_cost_the_turn() {
        let server = server(RpcConfig::default());
        let client = Some(ClientKey::of(IpAddr::from([127, 0, 0, 1])));
        let (outbox, pending) = (Outbox::new(1_000), Arc::new(Semaphore::new(1)));
        let spend = || {
            while server.inner.limiter.has_credit(client) {
                server.inner.limiter.charge(client, 1);
            }
        };
        let mut messages = [Message::Ping(Bytes::new()), Message::text("{}")].into_iter();
        let mut stream = futures::stream::poll_fn(|_| {
            // The client has no credit any more once the ping is there.
            spend();
            Poll::Ready(messages.next().map(Ok))
        });
        let next = next_message(&server, &outbox, &pending, &mut stream, client);
        let next = futures::poll!(Box::pin(next));
        assert!(matches!(next, Poll::Ready(Some((_, text))) if text == "{}"));
        let next = next_message(&server, &outbox, &pending, &mut stream, client);
        assert!(futures::poll!(Box::pin(next)).is_pending());
    }

    /// A client that does not read is cut off, and nobody waits for it any more.
    #[tokio::test(start_paused = true)]
    async fn a_client_that_does_not_read_ends() {
        let (io, mut client) = tokio::io::duplex(64);
        let socket = WebSocketStream::from_raw_socket(io, Role::Server, None).await;
        let (sink, _stream) = socket.split();
        let outbox = Arc::new(Outbox::new(1_000));
        let writer = tokio::spawn(write(sink, Arc::clone(&outbox), Duration::from_secs(30)));
        let (id, result) = (Arc::from("0x1"), Arc::from("1".repeat(300)));
        let started = tokio::time::Instant::now();
        let feed = async { while outbox.notify(&id, &result).await {} };
        let limit = Duration::from_secs(120);
        tokio::time::timeout(limit, feed)
            .await
            .expect("still waits");
        assert!(started.elapsed() >= READ_GRACE);
        writer.await.unwrap();
        assert!(outbox.is_closed());
        assert!(client.read_u8().await.is_ok());
    }

    #[test]
    fn content_type_accepts_json_and_rejects_plain_text() {
        let mut headers = HeaderMap::new();
        assert!(is_json_content_type(&headers));
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        assert!(is_json_content_type(&headers));
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        assert!(!is_json_content_type(&headers));
    }
}
