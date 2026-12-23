//! WebSocket `eth_subscribe` / `eth_unsubscribe`: `newHeads`, `logs`, `syncing`, and
//! (when enabled by extensions) `newPendingTransactions`.

use crate::{
    execution::ExecutionRules,
    logs::receipt_logs,
    recent::Block,
    rpc::{
        convert,
        error::{RpcError, RpcResult},
        filters::fresh_id,
        limits::{Budget, Held},
        metrics::Limit,
        params::{one, parse},
        Payload, Request, RpcExtensions, RpcServer,
    },
};
use alloy_primitives::B256;
use alloy_rpc_types_eth::{
    pubsub::{Params, SubscriptionKind},
    Filter, Log,
};
use parking_lot::Mutex;
use serde::Serialize;
use serde_json::Value;
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, OnceLock,
    },
    time::Duration,
};
use tokio::{
    sync::{
        broadcast::{self, error::RecvError},
        watch, Notify, OwnedSemaphorePermit,
    },
    task::AbortHandle,
};

const SYNC_POLL: Duration = Duration::from_secs(1);
const NOTIFIED_BLOCKS: usize = 16;

pub(crate) type Subscriptions = Arc<Mutex<HashMap<String, AbortHandle>>>;

#[derive(Debug)]
pub(crate) enum BytesGuard {
    Budget { _budget: Arc<Budget> },
    Held { _held: Held },
}

impl BytesGuard {
    pub(crate) const fn budget(budget: Arc<Budget>) -> Self {
        Self::Budget { _budget: budget }
    }

    pub(crate) const fn held(held: Held) -> Self {
        Self::Held { _held: held }
    }
}

#[derive(Debug)]
pub(crate) struct ReplyGuard {
    _bytes: Option<BytesGuard>,
    permit: Option<OwnedSemaphorePermit>,
}

impl ReplyGuard {
    pub(crate) const fn new(
        bytes: Option<BytesGuard>,
        permit: Option<OwnedSemaphorePermit>,
    ) -> Self {
        Self {
            _bytes: bytes,
            permit,
        }
    }

    const fn take_permit(&mut self) -> Option<OwnedSemaphorePermit> {
        self.permit.take()
    }
}

#[derive(Debug)]
pub(crate) enum Out {
    Response(String, ReplyGuard),
    Notification(Arc<str>, Arc<str>),
}

impl Out {
    pub(crate) fn into_text(self) -> String {
        match self {
            Self::Response(text, _) => text,
            Self::Notification(id, result) => format!(
                r#"{{"jsonrpc":"2.0","method":"eth_subscription","params":{{"subscription":"{id}","result":{result}}}}}"#
            ),
        }
    }
}

#[derive(Debug, Default)]
struct Queue {
    items: VecDeque<Out>,
    response_queued_bytes: usize,
    response_flushing_bytes: usize,
    notification_queued_bytes: usize,
    notification_flushing_bytes: usize,
    waiters: usize,
    closed: bool,
    close_reason: Option<&'static str>,
}

impl Queue {
    const fn response_buffered_bytes(&self) -> usize {
        self.response_queued_bytes
            .saturating_add(self.response_flushing_bytes)
    }

    const fn notification_buffered_bytes(&self) -> usize {
        self.notification_queued_bytes
            .saturating_add(self.notification_flushing_bytes)
    }

    const fn can_enqueue_response(&self, len: usize, max_bytes: usize) -> bool {
        let buffered = self.response_buffered_bytes();
        buffered == 0 || buffered.saturating_add(len) <= max_bytes
    }

    const fn has_reader_space(&self, max_bytes: usize) -> bool {
        let buffered = self.response_buffered_bytes();
        self.waiters == 0 && (buffered == 0 || buffered < max_bytes)
    }

    fn pop(&mut self) -> Option<Out> {
        let out = self.items.pop_front()?;
        match &out {
            Out::Response(text, _) => {
                self.response_queued_bytes = self.response_queued_bytes.saturating_sub(text.len());
            }
            Out::Notification(_, result) => {
                self.notification_queued_bytes =
                    self.notification_queued_bytes.saturating_sub(result.len());
            }
        }
        Some(out)
    }
}

#[derive(Debug)]
pub(crate) struct FlushBatch<'a> {
    outbox: &'a Outbox,
    response_bytes: usize,
    notification_bytes: usize,
}

impl FlushBatch<'_> {
    pub(crate) const fn total_bytes(&self) -> usize {
        self.response_bytes.saturating_add(self.notification_bytes)
    }
}

impl Drop for FlushBatch<'_> {
    fn drop(&mut self) {
        let total = self.total_bytes();
        if total == 0 {
            return;
        }
        let mut queue = self.outbox.queue.lock();
        queue.response_flushing_bytes = queue
            .response_flushing_bytes
            .saturating_sub(self.response_bytes);
        queue.notification_flushing_bytes = queue
            .notification_flushing_bytes
            .saturating_sub(self.notification_bytes);
        self.outbox.sub_tracked(total);
        drop(queue);
        if self.response_bytes > 0 {
            self.outbox.space.notify_waiters();
        }
    }
}

struct WaiterGuard<'a> {
    outbox: &'a Outbox,
    active: bool,
}

impl Drop for WaiterGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            let mut queue = self.outbox.queue.lock();
            queue.waiters = queue.waiters.saturating_sub(1);
            let wake = queue.waiters == 0;
            drop(queue);
            if wake {
                self.outbox.space.notify_waiters();
            }
        }
    }
}

#[derive(Debug)]
pub(crate) struct Outbox {
    queue: Mutex<Queue>,
    max_bytes: usize,
    tracked: Arc<AtomicUsize>,
    ready: Notify,
    space: Notify,
    closed: watch::Sender<bool>,
}

impl Outbox {
    pub(crate) fn new(max_bytes: usize, tracked: Arc<AtomicUsize>) -> Self {
        Self {
            queue: Mutex::new(Queue::default()),
            max_bytes,
            tracked,
            ready: Notify::new(),
            space: Notify::new(),
            closed: watch::Sender::new(false),
        }
    }

    fn add_tracked(&self, bytes: usize) {
        if bytes > 0 {
            self.tracked.fetch_add(bytes, Ordering::AcqRel);
        }
    }

    fn sub_tracked(&self, bytes: usize) {
        if bytes > 0 {
            let _ = self
                .tracked
                .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                    Some(current.saturating_sub(bytes))
                });
        }
    }

    pub(crate) const fn flushing(&self) -> FlushBatch<'_> {
        FlushBatch {
            outbox: self,
            response_bytes: 0,
            notification_bytes: 0,
        }
    }

    pub(crate) async fn wait_for_space(&self) -> bool {
        loop {
            let notified = self.space.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let queue = self.queue.lock();
                if queue.closed {
                    return false;
                }
                if queue.has_reader_space(self.max_bytes) {
                    return true;
                }
            }
            notified.await;
        }
    }

    async fn wait_for_space_for(&self, len: usize) -> bool {
        let mut waiter = WaiterGuard {
            outbox: self,
            active: false,
        };
        loop {
            let notified = self.space.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut queue = self.queue.lock();
                if queue.closed {
                    return false;
                }
                if queue.can_enqueue_response(len, self.max_bytes) {
                    return true;
                }
                if !waiter.active {
                    queue.waiters = queue.waiters.saturating_add(1);
                    waiter.active = true;
                }
            }
            notified.await;
        }
    }

    pub(crate) fn try_respond(
        &self,
        text: String,
        guard: ReplyGuard,
    ) -> Result<(), (String, ReplyGuard)> {
        let mut queue = self.queue.lock();
        if queue.closed || !queue.can_enqueue_response(text.len(), self.max_bytes) {
            return Err((text, guard));
        }
        let len = text.len();
        queue.response_queued_bytes = queue.response_queued_bytes.saturating_add(len);
        queue.items.push_back(Out::Response(text, guard));
        self.add_tracked(len);
        drop(queue);
        self.ready.notify_one();
        Ok(())
    }

    fn try_push_response(
        &self,
        text: String,
        guard: ReplyGuard,
        waiter: &mut WaiterGuard<'_>,
    ) -> Result<bool, (String, ReplyGuard)> {
        let mut queue = self.queue.lock();
        if queue.closed {
            return Ok(false);
        }
        if !queue.can_enqueue_response(text.len(), self.max_bytes) {
            if !waiter.active {
                queue.waiters = queue.waiters.saturating_add(1);
                waiter.active = true;
            }
            return Err((text, guard));
        }
        if waiter.active {
            queue.waiters = queue.waiters.saturating_sub(1);
            waiter.active = false;
        }
        let len = text.len();
        queue.response_queued_bytes = queue.response_queued_bytes.saturating_add(len);
        queue.items.push_back(Out::Response(text, guard));
        self.add_tracked(len);
        let wake_readers = queue.has_reader_space(self.max_bytes);
        drop(queue);
        self.ready.notify_one();
        if wake_readers {
            self.space.notify_waiters();
        }
        Ok(true)
    }

    pub(crate) async fn respond_wait(&self, mut text: String, mut guard: ReplyGuard) -> bool {
        let mut waiter = WaiterGuard {
            outbox: self,
            active: false,
        };
        loop {
            let notified = self.space.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            match self.try_push_response(text, guard, &mut waiter) {
                Ok(enqueued) => return enqueued,
                Err((returned_text, returned_guard)) => {
                    text = returned_text;
                    guard = returned_guard;
                }
            }
            notified.await;
        }
    }

    pub(crate) fn notify(&self, subscription: &Arc<str>, result: &Arc<str>) -> bool {
        let mut queue = self.queue.lock();
        if queue.closed {
            return false;
        }
        let len = result.len();
        if queue.notification_buffered_bytes().saturating_add(len) > self.max_bytes {
            drop(queue);
            self.close_with_reason("websocket send buffer exceeded");
            return false;
        }
        queue.notification_queued_bytes = queue.notification_queued_bytes.saturating_add(len);
        queue.items.push_back(Out::Notification(
            Arc::clone(subscription),
            Arc::clone(result),
        ));
        self.add_tracked(len);
        drop(queue);
        self.ready.notify_one();
        true
    }

    fn pop_for_write(queue: &mut Queue, flushing: &mut FlushBatch<'_>) -> Option<Out> {
        let out = queue.pop()?;
        match &out {
            Out::Response(text, _) => {
                queue.response_flushing_bytes =
                    queue.response_flushing_bytes.saturating_add(text.len());
                flushing.response_bytes = flushing.response_bytes.saturating_add(text.len());
            }
            Out::Notification(_, result) => {
                queue.notification_flushing_bytes = queue
                    .notification_flushing_bytes
                    .saturating_add(result.len());
                flushing.notification_bytes =
                    flushing.notification_bytes.saturating_add(result.len());
            }
        }
        Some(out)
    }

    pub(crate) async fn next_for_write(&self, flushing: &mut FlushBatch<'_>) -> Option<Out> {
        loop {
            let notified = self.ready.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut queue = self.queue.lock();
                if queue.closed {
                    return None;
                }
                if let Some(out) = Self::pop_for_write(&mut queue, flushing) {
                    return Some(out);
                }
            }
            notified.await;
        }
    }

    pub(crate) fn try_next_for_write(&self, flushing: &mut FlushBatch<'_>) -> Option<Out> {
        let mut queue = self.queue.lock();
        if queue.closed {
            None
        } else {
            Self::pop_for_write(&mut queue, flushing)
        }
    }

    pub(crate) fn close(&self) {
        self.close_inner(None);
    }

    pub(crate) fn close_with_reason(&self, reason: &'static str) {
        self.close_inner(Some(reason));
    }

    fn close_inner(&self, reason: Option<&'static str>) {
        let mut queue = self.queue.lock();
        queue.closed = true;
        if queue.close_reason.is_none() {
            queue.close_reason = reason;
        }
        queue.items.clear();
        let dropped = queue
            .response_queued_bytes
            .saturating_add(queue.notification_queued_bytes);
        queue.response_queued_bytes = 0;
        queue.notification_queued_bytes = 0;
        self.sub_tracked(dropped);
        drop(queue);
        self.closed.send_replace(true);
        self.ready.notify_one();
        self.space.notify_waiters();
    }

    pub(crate) fn close_reason(&self) -> Option<&'static str> {
        self.queue.lock().close_reason
    }

    pub(crate) fn is_closed(&self) -> bool {
        *self.closed.borrow()
    }

    pub(crate) async fn closed(&self) {
        let mut closed = self.closed.subscribe();
        let _ = closed.wait_for(|closed| *closed).await;
    }
}

impl Drop for Outbox {
    fn drop(&mut self) {
        let queue = self.queue.get_mut();
        let remaining = queue
            .response_queued_bytes
            .saturating_add(queue.notification_queued_bytes);
        queue.response_queued_bytes = 0;
        queue.notification_queued_bytes = 0;
        self.sub_tracked(remaining);
    }
}

#[derive(Debug)]
struct LogNote {
    log: Log,
    json: OnceLock<Option<Arc<str>>>,
}

#[derive(Debug)]
pub(crate) struct BlockNotes {
    block: Arc<Block>,
    header: OnceLock<Option<Arc<str>>>,
    logs: OnceLock<Vec<LogNote>>,
}

fn encode(value: &impl Serialize) -> Option<Arc<str>> {
    serde_json::to_string(value).ok().map(Arc::from)
}

impl BlockNotes {
    fn header(&self) -> Option<Arc<str>> {
        self.header
            .get_or_init(|| encode(&convert::header(self.block.header().clone())))
            .clone()
    }

    fn logs(&self, filter: &Filter) -> Vec<Arc<str>> {
        let logs = self.logs.get_or_init(|| {
            // The rows were decoded once before the block was sent, so this cannot fail.
            let receipts = self.block.receipts().unwrap_or_default().into_iter();
            receipts
                .flat_map(receipt_logs)
                .map(|log| LogNote {
                    log,
                    json: OnceLock::new(),
                })
                .collect()
        });
        logs.iter()
            .filter(|note| filter.matches(&note.log.inner))
            .filter_map(|note| note.json.get_or_init(|| encode(&note.log)).clone())
            .collect()
    }
}

#[derive(Debug, Default)]
pub(crate) struct Notifications {
    blocks: Mutex<VecDeque<(B256, Arc<BlockNotes>)>>,
}

impl Notifications {
    fn of(&self, block: &Arc<Block>) -> Arc<BlockNotes> {
        let mut blocks = self.blocks.lock();
        if let Some((_, notes)) = blocks.iter().rev().find(|(hash, _)| *hash == block.hash()) {
            return Arc::clone(notes);
        }
        let notes = Arc::new(BlockNotes {
            block: Arc::clone(block),
            header: OnceLock::new(),
            logs: OnceLock::new(),
        });
        blocks.push_back((block.hash(), Arc::clone(&notes)));
        if blocks.len() > NOTIFIED_BLOCKS {
            blocks.pop_front();
        }
        notes
    }
}

enum Feed {
    Heads(broadcast::Receiver<Arc<Block>>),
    Logs(broadcast::Receiver<Arc<Block>>, Box<Filter>),
    Pending {
        hashes: broadcast::Receiver<B256>,
        full: bool,
    },
    Syncing,
}

fn too_many_subscriptions() -> RpcError {
    RpcError::refused(
        Limit::Subscriptions,
        "too many subscriptions on this connection",
    )
}

pub(crate) async fn subscribe<R: ExecutionRules, X: RpcExtensions>(
    rpc: &RpcServer<R, X>,
    request: &Request,
    params: Value,
    outbox: &Arc<Outbox>,
    subscriptions: &Subscriptions,
    permit: &mut Option<OwnedSemaphorePermit>,
) -> RpcResult<()> {
    let inner = &rpc.inner;
    {
        let existing = subscriptions.lock();
        if outbox.is_closed() {
            return Err(RpcError::server("connection closed"));
        }
        if existing.len() >= inner.config.max_subscriptions {
            return Err(too_many_subscriptions());
        }
    }
    let feed = match parse::<(SubscriptionKind, Option<Params>)>(params, 2)? {
        (SubscriptionKind::NewHeads, _) => Feed::Heads(inner.feed.subscribe()),
        (SubscriptionKind::Logs, extra) => {
            let filter = match extra {
                Some(Params::Logs(filter)) => filter,
                None | Some(Params::None) => Box::default(),
                Some(Params::Bool(_) | Params::TransactionReceipts(_)) => {
                    return Err(RpcError::invalid_params("invalid logs filter"));
                }
            };
            inner.check_filter(&filter)?;
            Feed::Logs(inner.feed.subscribe(), filter)
        }
        (SubscriptionKind::NewPendingTransactions, extra) => {
            let Some(hashes) = inner.extensions.subscribe_pending() else {
                return Err(RpcError::unsupported(
                    "eth_subscribe(newPendingTransactions)",
                    "pending transaction stream is not configured on this server",
                ));
            };
            Feed::Pending {
                hashes,
                full: matches!(extra, Some(Params::Bool(true))),
            }
        }
        (SubscriptionKind::Syncing, _) => Feed::Syncing,
        (SubscriptionKind::TransactionReceipts, _) => {
            return Err(RpcError::invalid_params("unsupported subscription"));
        }
    };
    let id = format!("{:#x}", fresh_id()?);
    let mut reply = request.result(&id)?;
    let mut guard = ReplyGuard::new(
        Some(BytesGuard::budget(Arc::clone(&request.budget))),
        permit.take(),
    );
    loop {
        if !outbox.wait_for_space_for(reply.0.len()).await {
            *permit = guard.take_permit();
            request.discard_payload(reply.0.len());
            return Err(RpcError::server("connection closed"));
        }
        let mut subs = subscriptions.lock();
        if outbox.is_closed() {
            drop(subs);
            *permit = guard.take_permit();
            request.discard_payload(reply.0.len());
            return Err(RpcError::server("connection closed"));
        }
        if subs.len() >= inner.config.max_subscriptions {
            drop(subs);
            *permit = guard.take_permit();
            request.discard_payload(reply.0.len());
            return Err(too_many_subscriptions());
        }
        match outbox.try_respond(reply.0, guard) {
            Ok(()) => {
                let task = tokio::spawn(run(
                    rpc.clone(),
                    feed,
                    Arc::from(id.as_str()),
                    Arc::clone(outbox),
                ));
                subs.insert(id, task.abort_handle());
                return Ok(());
            }
            Err((text, returned_guard)) => {
                drop(subs);
                reply = Payload(text);
                guard = returned_guard;
            }
        }
    }
}

pub(crate) fn unsubscribe(params: Value, subscriptions: &Subscriptions) -> RpcResult<bool> {
    let id: String = one(params)?;
    let removed = subscriptions.lock().remove(&id.to_lowercase());
    removed.iter().for_each(AbortHandle::abort);
    Ok(removed.is_some())
}

async fn forward<T: Clone, R: IntoIterator<Item = Arc<str>>>(
    mut items: broadcast::Receiver<T>,
    id: &Arc<str>,
    outbox: &Outbox,
    results: impl Fn(T) -> R,
) {
    loop {
        let next = tokio::select! {
            biased;
            () = outbox.closed() => return,
            next = items.recv() => next,
        };
        match next {
            Ok(item) => {
                if !results(item)
                    .into_iter()
                    .all(|result| outbox.notify(id, &result))
                {
                    return;
                }
            }
            Err(RecvError::Lagged(skipped)) => {
                tracing::debug!(skipped, "websocket subscription lagged; closing connection");
                outbox.close_with_reason("subscription lagged; resubscribe");
                return;
            }
            Err(RecvError::Closed) => return,
        }
    }
}

async fn run<R: ExecutionRules, X: RpcExtensions>(
    rpc: RpcServer<R, X>,
    feed: Feed,
    id: Arc<str>,
    outbox: Arc<Outbox>,
) {
    let inner = &rpc.inner;
    match feed {
        Feed::Heads(blocks) => {
            forward(blocks, &id, &outbox, |block| {
                inner.notifications.of(&block).header()
            })
            .await;
        }
        Feed::Logs(blocks, filter) => {
            let logs = |block: Arc<Block>| {
                let bloom = block.header().header.logs_bloom;
                if bloom.is_zero() || filter.matches_bloom(bloom) {
                    inner.notifications.of(&block).logs(&filter)
                } else {
                    Vec::new()
                }
            };
            forward(blocks, &id, &outbox, logs).await;
        }
        Feed::Pending { hashes, full } => {
            let result = |hash| {
                if full {
                    inner
                        .extensions
                        .pending_transaction(hash)
                        .and_then(|tx| encode(&convert::pending_transaction(tx)))
                } else {
                    encode(&hash)
                }
            };
            forward(hashes, &id, &outbox, result).await;
        }
        Feed::Syncing => {
            let status = || serde_json::to_value(inner.extensions.sync_status()).ok();
            let mut last = status();
            loop {
                tokio::select! {
                    biased;
                    () = outbox.closed() => return,
                    () = tokio::time::sleep(SYNC_POLL) => {}
                }
                let now = status();
                if now == last {
                    continue;
                }
                if let Some(result) = now.as_ref().and_then(encode) {
                    if !outbox.notify(&id, &result) {
                        return;
                    }
                }
                last = now;
            }
        }
    }
}
