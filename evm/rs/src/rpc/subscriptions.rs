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
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::{
    sync::{
        broadcast::{self, error::RecvError},
        watch, Mutex as AsyncMutex, Notify, OwnedSemaphorePermit,
    },
    task::JoinHandle,
};

const SYNC_POLL: Duration = Duration::from_secs(1);
const NOTIFIED_BLOCKS: usize = 16;

pub(crate) type Subscriptions = Arc<Mutex<HashMap<String, JoinHandle<()>>>>;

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
        if self.total_bytes() == 0 {
            return;
        }
        let mut queue = self.outbox.queue.lock();
        queue.response_flushing_bytes = queue
            .response_flushing_bytes
            .saturating_sub(self.response_bytes);
        queue.notification_flushing_bytes = queue
            .notification_flushing_bytes
            .saturating_sub(self.notification_bytes);
        drop(queue);
        self.outbox.space.notify_waiters();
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
    ready: Notify,
    space: Notify,
    /// Held by the notification that is next. The others wait for it in order.
    next: AsyncMutex<()>,
    closed: watch::Sender<bool>,
}

impl Outbox {
    pub(crate) fn new(max_bytes: usize) -> Self {
        Self {
            queue: Mutex::new(Queue::default()),
            max_bytes,
            ready: Notify::new(),
            space: Notify::new(),
            next: AsyncMutex::new(()),
            closed: watch::Sender::new(false),
        }
    }

    pub(crate) const fn flushing(&self) -> FlushBatch<'_> {
        FlushBatch {
            outbox: self,
            response_bytes: 0,
            notification_bytes: 0,
        }
    }

    pub(crate) fn is_flushing(&self) -> bool {
        let queue = self.queue.lock();
        queue.response_flushing_bytes > 0 || queue.notification_flushing_bytes > 0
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

    /// Queues a notification, and waits for its turn and for room before. Returns `false` if the
    /// connection is closed.
    ///
    /// The wait ends. A client that does not read is cut off once a write takes too long, and that
    /// closes the outbox.
    pub(crate) async fn notify(&self, subscription: &Arc<str>, result: &Arc<str>) -> bool {
        let _next = self.next.lock().await;
        loop {
            let notified = self.space.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(queued) = self.try_notify(subscription, result) {
                return queued;
            }
            notified.await;
        }
    }

    /// Queues a notification if there is room for it, or no other one is buffered. Returns `None` if
    /// there is not, and `false` if the connection is closed.
    fn try_notify(&self, subscription: &Arc<str>, result: &Arc<str>) -> Option<bool> {
        let mut queue = self.queue.lock();
        if queue.closed {
            return Some(false);
        }
        let len = result.len();
        let buffered = queue.notification_buffered_bytes();
        if buffered > 0 && buffered.saturating_add(len) > self.max_bytes {
            return None;
        }
        queue.notification_queued_bytes = queue.notification_queued_bytes.saturating_add(len);
        queue.items.push_back(Out::Notification(
            Arc::clone(subscription),
            Arc::clone(result),
        ));
        drop(queue);
        self.ready.notify_one();
        Some(true)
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
        queue.response_queued_bytes = 0;
        queue.notification_queued_bytes = 0;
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

#[derive(Debug)]
struct LogNote {
    log: Log,
    json: OnceLock<Option<Arc<str>>>,
}

#[derive(Debug)]
pub(crate) struct BlockNotes {
    block: Arc<Block>,
    header: OnceLock<Option<Arc<str>>>,
    logs: OnceLock<Arc<[LogNote]>>,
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

    fn logs<'a>(&self, filter: &'a Filter) -> impl Iterator<Item = Arc<str>> + 'a {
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

        // Each subscriber holds a position in the shared block while waiting for room.
        let logs = Arc::clone(logs);
        (0..logs.len()).filter_map(move |index| {
            let note = &logs[index];
            if !filter.matches(&note.log.inner) {
                return None;
            }
            note.json.get_or_init(|| encode(&note.log)).clone()
        })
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
            let full = matches!(extra, Some(Params::Bool(true)));
            if full && !inner.extensions.supports_full_pending() {
                return Err(RpcError::invalid_params(
                    "full pending transactions are not supported",
                ));
            }
            Feed::Pending { hashes, full }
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
                subs.insert(id, task);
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

/// Ends a subscription. It sends nothing more once this returns.
pub(crate) async fn unsubscribe(params: Value, subscriptions: &Subscriptions) -> RpcResult<bool> {
    let id: String = one(params)?;
    let removed = subscriptions.lock().remove(&id.to_lowercase());
    let Some(task) = removed else {
        return Ok(false);
    };
    task.abort();
    // It may be about to send on another thread, and ends only when it yields.
    let _ = task.await;
    Ok(true)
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
                for result in results(item) {
                    if !outbox.notify(id, &result).await {
                        return;
                    }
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
                (bloom.is_zero() || filter.matches_bloom(bloom))
                    .then(|| inner.notifications.of(&block).logs(&filter))
                    .into_iter()
                    .flatten()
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
                    if !outbox.notify(&id, &result).await {
                        return;
                    }
                }
                last = now;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A subscriber waiting for its first send has no references to later matches.
    #[tokio::test]
    async fn a_full_queue_stops_log_collection() {
        let rpc = crate::rpc::tests::server(Default::default());
        let log: alloy_primitives::Log = Default::default();
        let (_, prepared) = crate::recent::tests::prepared_with(1, 0, vec![vec![log.clone(), log]]);
        let block = Arc::new(Block::prepared(&prepared).unwrap());
        let notes = rpc.inner.notifications.of(&block);
        let (blocks, items) = broadcast::channel(1);
        let outbox = Arc::new(Outbox::new(1));
        let id = Arc::from("id");
        assert!(outbox.notify(&id, &Arc::from("0")).await);

        // Stop before the first match can enter the queue.
        blocks.send(block).unwrap();
        let forward = run(rpc, Feed::Logs(items, Box::default()), id, outbox);
        tokio::pin!(forward);
        assert!(futures::poll!(&mut forward).is_pending());
        let logs = notes.logs.get().unwrap();
        assert!(logs[0].json.get().is_some());
        assert!(logs[1].json.get().is_none());
    }

    /// A block with more logs than the buffer holds reaches a client that reads.
    #[tokio::test]
    async fn a_large_block_waits_for_room() {
        const LOGS: usize = 50;
        let outbox = Arc::new(Outbox::new(1_000));
        let buffered = || outbox.queue.lock().notification_buffered_bytes();
        let (blocks, items) = broadcast::channel(4);
        let log = |at: usize| -> Arc<str> { format!("{at:0300}").into() };
        let forwarding = {
            let outbox = Arc::clone(&outbox);
            tokio::spawn(async move {
                let logs = |count| (0..count).map(log);
                forward(items, &Arc::from("0x1"), &outbox, logs).await;
            })
        };
        blocks.send(LOGS).unwrap();
        blocks.send(1).unwrap();
        for at in (0..LOGS).chain([0]) {
            let mut flushing = outbox.flushing();
            let next = outbox.next_for_write(&mut flushing).await;
            assert!(buffered() <= 1_000);
            let Some(Out::Notification(_, result)) = next else {
                panic!("log {at}: {next:?}");
            };
            assert_eq!(result, log(at));
        }

        // One that is larger than the buffer goes alone.
        let large: Arc<str> = "1".repeat(5_000).into();
        assert!(outbox.notify(&Arc::from("0x1"), &large).await);
        blocks.send(1).unwrap();
        tokio::task::yield_now().await;
        assert_eq!(buffered(), 5_000);

        // Nobody waits for room in a connection that is closed.
        outbox.close();
        forwarding.await.unwrap();
    }

    /// One that needs an empty buffer gets it, however many others there are.
    #[tokio::test]
    async fn notifications_wait_in_order() {
        let outbox = Arc::new(Outbox::new(1_000));
        let notify = |len: usize| {
            let (outbox, result) = (Arc::clone(&outbox), Arc::from("1".repeat(len)));
            async move { outbox.notify(&Arc::from("0x1"), &result).await }
        };
        assert!(notify(600).await);
        for len in [5_000, 300, 300, 300] {
            tokio::spawn(notify(len));
        }
        for len in [600, 5_000, 300, 300, 300] {
            tokio::task::yield_now().await;
            let mut flushing = outbox.flushing();
            let next = outbox.next_for_write(&mut flushing).await;
            let Some(Out::Notification(_, result)) = next else {
                panic!("{next:?}");
            };
            assert_eq!(result.len(), len);
        }
    }

    /// A subscription may be about to send when its end is asked for. The answer comes after that.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn nothing_follows_the_answer_to_unsubscribe() {
        let (busy, started) = tokio::sync::oneshot::channel();
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let sent = Arc::new(OnceLock::new());
        let task = {
            let sent = Arc::clone(&sent);
            tokio::spawn(async move {
                busy.send(()).unwrap();
                // Nothing yields here, so it cannot be aborted yet.
                wait.recv().unwrap();
                sent.set(()).unwrap();
                std::future::pending().await
            })
        };
        started.await.unwrap();
        let subscriptions = Subscriptions::default();
        subscriptions.lock().insert("0x1".into(), task);
        let mut end = Box::pin(unsubscribe(serde_json::json!(["0x1"]), &subscriptions));
        let waits = futures::poll!(&mut end).is_pending();
        go.send(()).unwrap();
        assert!(waits, "it may still send");
        assert!(subscriptions.lock().is_empty());
        assert!(end.await.unwrap());
        assert!(sent.get().is_some());
    }
}
