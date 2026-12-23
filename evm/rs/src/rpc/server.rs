//! HTTP and WebSocket JSON-RPC transport on a single port (`POST /`, `GET /`, `GET /health`).

use crate::{
    execution::ExecutionRules,
    rpc::{
        error::{RpcError, RpcResult, INTERNAL_ERROR, INVALID_REQUEST, PARSE_ERROR},
        error_response, eth,
        limits::{body_cost, Budget, ClientKey, Exhausted},
        listener::{Guarded, Peer, WRITE_STALL},
        metrics::Limit,
        subscriptions::{self, BytesGuard, Out, Outbox, ReplyGuard, Subscriptions},
        Payload, Request, RpcExtensions, RpcServer, Slot,
    },
};
use axum::{
    body::{Body, Bytes},
    extract::{
        ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade},
        ConnectInfo, State,
    },
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};
use futures::{
    future::BoxFuture,
    stream::{SplitSink, SplitStream},
    SinkExt as _, Stream, StreamExt as _,
};
use serde_json::{json, Value};
use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{atomic::Ordering, Arc},
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    net::TcpListener,
    sync::{OwnedSemaphorePermit, Semaphore},
};
use tower_http::cors::{AllowOrigin, CorsLayer};

/// Fast O(N) pre-parse scan that detects top-level JSON arrays with more than `max_batch`
/// elements without materializing a `serde_json::Value` tree.
fn exceeds_batch_limit(raw: &[u8], max_batch: usize) -> Option<usize> {
    let mut i = 0usize;
    while i < raw.len() && raw[i].is_ascii_whitespace() {
        i += 1;
    }
    if raw.get(i) != Some(&b'[') {
        return None;
    }
    i += 1;
    let mut depth = 1usize;
    let mut in_string = false;
    let mut escaped = false;
    let mut commas = 0usize;
    while i < raw.len() {
        let b = raw[i];
        i += 1;
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'[' | b'{' => depth = depth.saturating_add(1),
            b']' | b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    break;
                }
            }
            b',' if depth == 1 => {
                commas = commas.saturating_add(1);
                if commas >= max_batch {
                    return Some(commas.saturating_add(1));
                }
            }
            _ => {}
        }
    }
    None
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

fn serialize_valid_id(id: &Value) -> Option<Arc<str>> {
    matches!(id, Value::Null | Value::String(_) | Value::Number(_))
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

const fn held_for(len: usize) -> usize {
    len.saturating_mul(2)
}

impl<R: ExecutionRules, X: RpcExtensions> RpcServer<R, X> {
    /// Request and response bytes currently reserved in flight across all clients.
    #[must_use]
    pub fn in_flight_bytes(&self) -> usize {
        self.inner.in_flight.used()
    }

    /// Bytes currently queued or flushing across all open WebSocket outboxes.
    #[must_use]
    pub fn ws_buffered_bytes(&self) -> usize {
        self.inner.ws_queued.load(Ordering::Acquire)
    }

    /// Builds the Axum router (`POST /`, `GET /` WebSocket upgrade, `GET /health`).
    ///
    /// Does not start the head task. Without [`Self::start_head_task`], each request looks up the
    /// head in the Store, and WebSocket clients hear only of blocks passed to
    /// [`Self::notify_block`]. With it, wait for [`Self::ready`] before you serve the router.
    ///
    /// Exposed publicly so embedders can mount TLS, auth, or custom middleware layers. When
    /// served outside [`Self::bind`]/[`Self::serve`], connection caps and TCP idle timeouts are
    /// the embedder's responsibility; per-client rate limiting falls back to `X-Forwarded-For`
    /// when `trust_forwarded_for` is enabled.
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
        let listener = Guarded::new(
            listener,
            Arc::clone(&self.inner.connections),
            Arc::clone(&self.inner.metrics),
            idle,
        );
        let service = self.router().into_make_service_with_connect_info::<Peer>();
        let feed = Arc::clone(&self.inner.feed);
        Ok((local, async move {
            feed.started().await;
            tracing::info!(%local, "exoware-evm json-rpc listening (http and ws)");
            axum::serve(listener, service).await
        }))
    }

    /// Serves HTTP and WebSocket JSON-RPC on `addr` until failure.
    pub async fn serve(self, addr: SocketAddr) -> io::Result<()> {
        let (_, server) = self.bind(addr).await?;
        server.await
    }

    /// Handles a raw JSON-RPC payload (single request or batch) in-process without rate limiting.
    pub async fn handle(&self, payload: &[u8]) -> Option<String> {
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
        if let Some(count) = exceeds_batch_limit(payload.as_ref(), inner.config.max_batch) {
            drop(payload);
            let err = if inner.limiter.charge(client, 1) {
                RpcError::refused(
                    Limit::Batch,
                    format!(
                        "batch of at least {count} exceeds the limit of {}",
                        inner.config.max_batch
                    ),
                )
            } else {
                rate_limited()
            };
            return Some(self.whole_error(&budget, client, &err));
        }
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
                    .and_then(|removed| request.result(&removed))
            }
            _ => {
                let fut: BoxFuture<'_, RpcResult<Payload>> = if let Some(entry) =
                    self.inner.custom_methods.get(method)
                {
                    let ctx =
                        crate::rpc::MethodContext::new(Arc::clone(&self.inner), request.clone());
                    (entry.handler)(ctx, params)
                } else {
                    Box::pin(eth::call(&self.inner, request, method, params))
                };
                match tokio::time::timeout_at(request.deadline.into(), fut).await {
                    Ok(res) => res,
                    Err(_) => Err(RpcError::timed_out()),
                }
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

    fn client_opt(&self, headers: &HeaderMap, peer: Option<SocketAddr>) -> Option<ClientKey> {
        client_ip_opt(headers, peer, self.inner.config.trust_forwarded_for).map(ClientKey::of)
    }
}

fn plain(status: StatusCode, text: String) -> Response {
    (status, [(header::CONTENT_TYPE, "application/json")], text).into_response()
}

struct Chunks {
    rest: Bytes,
    expires: Instant,
    _bytes: BytesGuard,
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
        let len = self.rest.len().min(CHUNK);
        Poll::Ready(Some(Ok(self.rest.split_to(len))))
    }
}

impl IntoResponse for Reply {
    fn into_response(self) -> Response {
        let Some(bytes) = self.bytes else {
            return plain(StatusCode::OK, self.text);
        };
        let len = self.text.len();
        let expires = deadline_in(drain_timeout(len));
        let body = Body::from_stream(Chunks {
            rest: Bytes::from(self.text),
            expires,
            _bytes: bytes,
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
    let peer = request
        .extensions()
        .get::<ConnectInfo<Peer>>()
        .map(|ConnectInfo(Peer(addr))| *addr);
    let client = rpc.client_opt(request.headers(), peer);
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
    peer: Option<axum::Extension<ConnectInfo<Peer>>>,
    headers: HeaderMap,
    upgrade: WebSocketUpgrade,
) -> Response {
    let inner = &rpc.inner;
    if !ws_origin_allowed(&headers, &inner.config.cors_origins) {
        return rpc.refuse(
            StatusCode::FORBIDDEN,
            &RpcError::server("WebSocket origin not allowed"),
        );
    }
    let client = rpc.client_opt(
        &headers,
        peer.map(|axum::Extension(ConnectInfo(Peer(addr)))| addr),
    );
    if !inner.limiter.charge(client, WS_CONNECT_COST) {
        return rpc.refuse(StatusCode::TOO_MANY_REQUESTS, &rate_limited());
    }
    let Ok(slot) = inner.websockets.hold(client, 1) else {
        return rpc.refuse(
            StatusCode::TOO_MANY_REQUESTS,
            &RpcError::refused(Limit::WebSockets, "too many WebSocket connections"),
        );
    };
    let max = inner.config.max_request_bytes;
    upgrade
        .max_message_size(max)
        .max_frame_size(max)
        .on_upgrade(move |socket| connection(rpc, socket, client, slot))
}

async fn connection<R: ExecutionRules, X: RpcExtensions>(
    rpc: RpcServer<R, X>,
    socket: WebSocket,
    client: Option<ClientKey>,
    slot: crate::rpc::limits::Held,
) {
    let config = &rpc.inner.config;
    let (sink, mut stream) = socket.split();
    let ws = Arc::new(Ws {
        outbox: Arc::new(Outbox::new(
            config.ws_buffer_bytes,
            Arc::clone(&rpc.inner.ws_queued),
        )),
        subscriptions: Arc::default(),
    });
    let mut writer = tokio::spawn(write(sink, Arc::clone(&ws.outbox), config.ws_ping_interval));
    let pending = Arc::new(Semaphore::new(WS_PENDING));
    let mut requests = tokio::task::JoinSet::new();
    while let Some((permit, payload)) =
        next_message(&rpc, &ws.outbox, &pending, &mut stream, client).await
    {
        while requests.try_join_next().is_some() {}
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

async fn next_message<R: ExecutionRules, X: RpcExtensions>(
    rpc: &RpcServer<R, X>,
    outbox: &Outbox,
    pending: &Arc<Semaphore>,
    stream: &mut SplitStream<WebSocket>,
    client: Option<ClientKey>,
) -> Option<(OwnedSemaphorePermit, Bytes)> {
    loop {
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
        let next = tokio::select! {
            next = tokio::time::timeout(rpc.inner.config.idle_timeout, stream.next()) => next,
            () = outbox.closed() => return None,
        };
        let Ok(Some(Ok(message))) = next else {
            tracing::debug!(?client, "websocket closed, idle or failed");
            return None;
        };
        match message {
            Message::Text(text) => return Some((permit, Bytes::from(text))),
            Message::Binary(bytes) => return Some((permit, bytes)),
            Message::Close(_) => return None,
            Message::Ping(_) | Message::Pong(_) => {}
        }
    }
}

async fn write(mut sink: SplitSink<WebSocket, Message>, outbox: Arc<Outbox>, ping: Duration) {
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
            code: axum::extract::ws::close_code::POLICY,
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

async fn send_batch(
    sink: &mut SplitSink<WebSocket, Message>,
    messages: Vec<Message>,
) -> Result<(), axum::Error> {
    for message in messages {
        sink.feed(message).await?;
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

async fn ws_message<R: ExecutionRules, X: RpcExtensions>(
    rpc: &RpcServer<R, X>,
    payload: Bytes,
    client: Option<ClientKey>,
    ws: &Ws,
    permit: OwnedSemaphorePermit,
) {
    let inner = &rpc.inner;
    let held = match inner.in_flight.hold(client, held_for(payload.len())) {
        Ok(held) => held,
        Err(cause) => {
            drop(payload);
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

    #[test]
    fn exceeds_batch_limit_detects_oversized_arrays_without_parsing() {
        assert_eq!(exceeds_batch_limit(br#"{"jsonrpc":"2.0"}"#, 2), None);
        assert_eq!(exceeds_batch_limit(b"[{},{}]", 2), None);
        assert_eq!(exceeds_batch_limit(b"[{},{},{}]", 2), Some(3));
        // Commas inside strings or nested objects do not count as top-level elements.
        assert_eq!(
            exceeds_batch_limit(br#"[{"a":"1,2,3","b":[1,2,3]},{"c":4}]"#, 2),
            None
        );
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
