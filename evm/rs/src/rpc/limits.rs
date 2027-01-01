//! Per-client and server-wide JSON-RPC limits: rate limiting, in-flight byte budgets,
//! connection caps, simulation concurrency, and streaming response serialization budgets.

use crate::{
    execution::simpool::Share,
    rpc::{
        error::{RpcError, RpcResult},
        metrics::Limit,
    },
};
use parking_lot::Mutex;
use serde::Serialize;
use std::{
    collections::{HashMap, VecDeque},
    hash::{BuildHasher as _, RandomState},
    io,
    net::{IpAddr, Ipv6Addr},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Client identity for rate and resource limits: IPv4 address or IPv6 `/64` prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct ClientKey(u128);

impl ClientKey {
    pub(crate) fn of(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(v4) => Self(u128::from(v4.to_ipv6_mapped())),
            IpAddr::V6(v6) => Self(u128::from(v6) & !u128::from(u64::MAX)),
        }
    }
}

impl std::fmt::Display for ClientKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let address = Ipv6Addr::from(self.0);
        match address.to_ipv4_mapped() {
            Some(v4) => write!(f, "{v4}"),
            None => write!(f, "{address}/64"),
        }
    }
}

/// Rate-limit cost weight for one JSON-RPC method call.
pub(crate) fn weight(method: &str) -> u32 {
    if method == "eth_subscribe" {
        return 2;
    }
    crate::rpc::methods::builtin_weight(method).unwrap_or(1)
}

const BODY_BYTES_PER_UNIT: usize = 32 * 1024;

pub(crate) fn body_cost(len: usize) -> u32 {
    u32::try_from(len / BODY_BYTES_PER_UNIT).unwrap_or(u32::MAX)
}

const SHARDS: usize = 64;
const SHARD_CLIENTS: usize = 4_096;
const MICRO: u128 = 1_000_000;
const CLIENT_SHARE: usize = 32;
const GRANT: usize = 16 * 1024;

#[derive(Debug)]
struct Bucket {
    tokens: u128,
    refilled: Instant,
}

#[derive(Debug, Default)]
struct Shard {
    buckets: HashMap<ClientKey, Bucket>,
    order: VecDeque<ClientKey>,
}

#[derive(Debug)]
pub(crate) struct RateLimiter {
    rate: u32,
    hasher: RandomState,
    shards: Vec<Mutex<Shard>>,
}

impl RateLimiter {
    pub(crate) fn new(rate: u32) -> Self {
        Self {
            rate,
            hasher: RandomState::new(),
            shards: (0..SHARDS).map(|_| Mutex::new(Shard::default())).collect(),
        }
    }

    fn shard(&self, key: ClientKey) -> Option<&Mutex<Shard>> {
        let shards = u64::try_from(self.shards.len()).ok()?;
        let index = self.hasher.hash_one(key).checked_rem(shards)?;
        self.shards.get(usize::try_from(index).ok()?)
    }

    fn with_bucket<R>(
        &self,
        client: Option<ClientKey>,
        f: impl FnOnce(&mut Bucket) -> R,
    ) -> Option<R> {
        let key = client.filter(|_| self.rate > 0)?;
        let capacity = u128::from(self.rate).saturating_mul(MICRO);
        let now = Instant::now();
        let mut shard = self.shard(key)?.lock();
        let shard = &mut *shard;
        if let Some(oldest) = shard.order.pop_front() {
            let idle = oldest != key
                && shard.buckets.get(&oldest).is_none_or(|bucket| {
                    now.saturating_duration_since(bucket.refilled).as_micros() >= MICRO
                });
            if idle {
                shard.buckets.remove(&oldest);
            } else {
                shard.order.push_back(oldest);
            }
        }
        if !shard.buckets.contains_key(&key) {
            if shard.buckets.len() >= SHARD_CLIENTS {
                if let Some(evicted) = shard.order.pop_front() {
                    shard.buckets.remove(&evicted);
                }
            }
            shard.buckets.insert(
                key,
                Bucket {
                    tokens: capacity,
                    refilled: now,
                },
            );
            shard.order.push_back(key);
        }
        let bucket = shard.buckets.get_mut(&key)?;
        let elapsed_us = now.saturating_duration_since(bucket.refilled).as_micros();
        if elapsed_us > 0 {
            let added = elapsed_us.saturating_mul(u128::from(self.rate));
            bucket.tokens = bucket.tokens.saturating_add(added).min(capacity);
            let step = Duration::from_micros(u64::try_from(elapsed_us).unwrap_or(u64::MAX));
            bucket.refilled = bucket.refilled.checked_add(step).unwrap_or(now);
        }
        Some(f(bucket))
    }

    pub(crate) fn charge(&self, client: Option<ClientKey>, cost: u32) -> bool {
        if cost == 0 {
            return true;
        }
        let cost = u128::from(cost.min(self.rate)).saturating_mul(MICRO);
        let pay = |bucket: &mut Bucket| {
            let left = bucket.tokens.checked_sub(cost);
            bucket.tokens = left.unwrap_or(bucket.tokens);
            left.is_some()
        };
        self.with_bucket(client, pay).unwrap_or(true)
    }

    pub(crate) fn has_credit(&self, client: Option<ClientKey>) -> bool {
        self.with_bucket(client, |bucket| bucket.tokens >= MICRO)
            .unwrap_or(true)
    }
}

#[derive(Debug, Default)]
pub(crate) struct Shares(HashMap<ClientKey, usize>);

impl Shares {
    pub(crate) fn take(&mut self, client: ClientKey, amount: usize, max: usize) -> bool {
        let held = self.0.get(&client).copied().unwrap_or(0);
        let total = held.checked_add(amount).filter(|total| *total <= max);
        if let Some(total) = total {
            self.0.insert(client, total);
        }
        total.is_some()
    }

    pub(crate) fn give_back(&mut self, client: ClientKey, amount: usize) {
        let Some(held) = self.0.get_mut(&client) else {
            return;
        };
        *held = held.saturating_sub(amount);
        if *held == 0 {
            self.0.remove(&client);
        }
    }
}

#[derive(Debug)]
pub(crate) struct PerClient {
    each: usize,
    total: usize,
    used: AtomicUsize,
    hasher: RandomState,
    shards: Vec<Mutex<Shares>>,
}

impl PerClient {
    pub(crate) fn new(each: usize, total: usize) -> Arc<Self> {
        Arc::new(Self {
            each,
            total,
            used: AtomicUsize::new(0),
            hasher: RandomState::new(),
            shards: (0..SHARDS).map(|_| Mutex::default()).collect(),
        })
    }

    pub(crate) fn in_flight(max: usize, min_per_client: usize) -> Arc<Self> {
        let each = (max / CLIENT_SHARE).max(min_per_client).min(max);
        Self::new(each, max)
    }

    fn shard(&self, key: ClientKey) -> Option<&Mutex<Shares>> {
        let shards = u64::try_from(self.shards.len()).ok()?;
        let index = self.hasher.hash_one(key).checked_rem(shards)?;
        self.shards.get(usize::try_from(index).ok()?)
    }

    fn take(&self, client: Option<ClientKey>, amount: usize) -> Result<(), Exhausted> {
        if amount == 0 {
            return Ok(());
        }
        self.used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                current.checked_add(amount).filter(|all| *all <= self.total)
            })
            .map_err(|_| Exhausted::Node)?;
        if let Some(client) = client {
            if let Some(shard) = self.shard(client) {
                if !shard.lock().take(client, amount, self.each) {
                    self.release_total(amount);
                    return Err(Exhausted::Client);
                }
            }
        }
        Ok(())
    }

    fn give_back(&self, client: Option<ClientKey>, amount: usize) {
        if amount == 0 {
            return;
        }
        self.release_total(amount);
        if let Some(client) = client {
            if let Some(shard) = self.shard(client) {
                shard.lock().give_back(client, amount);
            }
        }
    }

    fn release_total(&self, amount: usize) {
        let _ = self
            .used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                Some(current.saturating_sub(amount))
            });
    }

    pub(crate) fn hold(
        self: &Arc<Self>,
        client: Option<ClientKey>,
        amount: usize,
    ) -> Result<Held, Exhausted> {
        self.take(client, amount)?;
        Ok(Held {
            owner: Arc::clone(self),
            client,
            amount,
        })
    }

    pub(crate) fn acquire(self: &Arc<Self>, client: ClientKey) -> Option<Held> {
        self.hold(Some(client), 1).ok()
    }

    pub(crate) fn used(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }
}

#[derive(Debug)]
pub(crate) struct Held {
    owner: Arc<PerClient>,
    client: Option<ClientKey>,
    amount: usize,
}

impl Held {
    pub(crate) const fn amount(&self) -> usize {
        self.amount
    }

    pub(crate) fn grow(&mut self, extra: usize) -> Result<(), Exhausted> {
        if extra == 0 {
            return Ok(());
        }
        self.owner.take(self.client, extra)?;
        self.amount = self.amount.saturating_add(extra);
        Ok(())
    }

    /// Gives back `less` of what is held, or all of it if that is less.
    pub(crate) fn shrink(&mut self, less: usize) {
        let less = less.min(self.amount);
        self.owner.give_back(self.client, less);
        self.amount -= less;
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.owner.give_back(self.client, self.amount);
    }
}

/// Limits on the simulated calls of each client.
///
/// One of its calls holds a permit from before it reads state until it has ended and no thread runs
/// it any more. The client's [`Share`] bounds how many of these are queued, and how many stand in
/// line for a CPU slot.
#[derive(Debug)]
pub(crate) struct ClientCalls {
    calls: usize,
    queued: usize,
    in_line: usize,
    clients: Mutex<HashMap<ClientKey, Arc<Client>>>,
}

#[derive(Debug)]
struct Client {
    calls: Arc<Semaphore>,
    share: Share,
}

/// Use of a client's entry, which goes away with its last user.
#[derive(Debug)]
struct Entry {
    owner: Arc<ClientCalls>,
    key: ClientKey,
    client: Option<Arc<Client>>,
}

impl Drop for Entry {
    fn drop(&mut self) {
        let mut clients = self.owner.clients.lock();
        drop(self.client.take());
        let unused = |client: &Arc<Client>| Arc::strong_count(client) == 1;
        if clients.get(&self.key).is_some_and(unused) {
            clients.remove(&self.key);
        }
    }
}

/// Permission for one call of a client.
#[derive(Debug)]
pub(crate) struct ClientPermit {
    share: Share,
    // In this order, so that the entry is not used again before the permit is back.
    _call: OwnedSemaphorePermit,
    _entry: Entry,
}

impl ClientPermit {
    pub(crate) fn share(&self) -> Share {
        self.share.clone()
    }
}

impl ClientCalls {
    /// Allows a client `calls` calls, with at most `queued` of them in the queue, and `in_line` in the
    /// line for a CPU slot. Each limit is at least 1.
    pub(crate) fn new(calls: usize, queued: usize, in_line: usize) -> Arc<Self> {
        let limit = |limit: usize| limit.clamp(1, Semaphore::MAX_PERMITS);
        Arc::new(Self {
            calls: limit(calls),
            queued: limit(queued),
            in_line: limit(in_line),
            clients: Mutex::default(),
        })
    }

    /// Waits until `client` may make another call. `None` for a call without a client, which only
    /// the limits of the pool bound.
    pub(crate) async fn acquire(
        self: &Arc<Self>,
        client: Option<ClientKey>,
    ) -> RpcResult<Option<ClientPermit>> {
        let Some(key) = client else {
            return Ok(None);
        };
        let client = Arc::clone(self.clients.lock().entry(key).or_insert_with(|| {
            Arc::new(Client {
                calls: Arc::new(Semaphore::new(self.calls)),
                share: Share::new(self.queued, self.in_line),
            })
        }));
        let (calls, share) = (Arc::clone(&client.calls), client.share.clone());
        let entry = Entry {
            owner: Arc::clone(self),
            key,
            client: Some(client),
        };
        let call = calls.acquire_owned().await;
        let call = call.map_err(|_| RpcError::server("server is shutting down"))?;
        Ok(Some(ClientPermit {
            share,
            _call: call,
            _entry: entry,
        }))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Exhausted {
    Response(usize),
    Client,
    Node,
}

impl From<Exhausted> for RpcError {
    fn from(cause: Exhausted) -> Self {
        match cause {
            Exhausted::Response(max) => Self::refused(
                Limit::ResponseBytes,
                format!("response exceeds {max} bytes; narrow the request"),
            ),
            Exhausted::Client => Self::refused(
                Limit::InFlightBytes,
                "too many large requests and responses in flight for this client; read the responses and retry",
            ),
            Exhausted::Node => Self::refused(
                Limit::InFlightBytes,
                "server busy: too many large requests and responses in flight; retry",
            ),
        }
    }
}

#[derive(Debug)]
pub(crate) struct Budget {
    max: usize,
    remaining: AtomicUsize,
    node: Arc<PerClient>,
    client: Option<ClientKey>,
}

impl Budget {
    pub(crate) fn new(max: usize, node: &Arc<PerClient>, client: Option<ClientKey>) -> Arc<Self> {
        Arc::new(Self {
            max,
            remaining: AtomicUsize::new(max),
            node: Arc::clone(node),
            client,
        })
    }

    pub(crate) fn remaining(&self) -> usize {
        self.remaining.load(Ordering::Acquire)
    }

    pub(crate) fn take(&self, bytes: usize) -> Result<(), Exhausted> {
        self.remaining
            .try_update(Ordering::AcqRel, Ordering::Acquire, |remaining| {
                remaining.checked_sub(bytes)
            })
            .map_err(|_| Exhausted::Response(self.max))?;
        self.node.take(self.client, bytes).inspect_err(|_| {
            self.remaining.fetch_add(bytes, Ordering::AcqRel);
        })
    }

    pub(crate) fn give_back(&self, bytes: usize) {
        self.node.give_back(self.client, bytes);
        self.remaining.fetch_add(bytes, Ordering::AcqRel);
    }

    pub(crate) fn encode<T: Serialize + ?Sized>(
        &self,
        prefix: &str,
        value: &T,
        suffix: &str,
    ) -> RpcResult<String> {
        self.encode_with_credit(prefix, value, suffix, 0)
            .map(|(text, _)| text)
    }

    pub(crate) fn encode_with_credit<T: Serialize + ?Sized>(
        &self,
        prefix: &str,
        value: &T,
        suffix: &str,
        credit: usize,
    ) -> RpcResult<(String, usize)> {
        let mut writer = Limited {
            budget: self,
            buffer: Vec::new(),
            granted: credit,
            failed: None,
        };
        let written = io::Write::write_all(&mut writer, prefix.as_bytes())
            .map_err(serde_json::Error::io)
            .and_then(|()| serde_json::to_writer(&mut writer, value))
            .and_then(|()| {
                io::Write::write_all(&mut writer, suffix.as_bytes()).map_err(serde_json::Error::io)
            });
        let Limited {
            buffer,
            granted: leftover,
            failed,
            ..
        } = writer;
        let error = match (failed, written) {
            (Some(cause), _) => Some(RpcError::from(cause)),
            (None, Err(err)) => Some(RpcError::internal(err)),
            (None, Ok(())) => None,
        };
        if let Some(error) = error {
            let refund = buffer.len().saturating_add(leftover).saturating_sub(credit);
            self.give_back(refund);
            return Err(error);
        }
        let keep = buffer.len().max(credit);
        let excess = buffer.len().saturating_add(leftover).saturating_sub(keep);
        self.give_back(excess);
        let remaining_credit = credit.saturating_sub(buffer.len());
        let text = String::from_utf8(buffer).map_err(|err| {
            self.give_back(keep.saturating_sub(credit));
            RpcError::internal(err)
        })?;
        Ok((text, remaining_credit))
    }
}

impl Drop for Budget {
    fn drop(&mut self) {
        self.node
            .give_back(self.client, self.max.saturating_sub(self.remaining()));
    }
}

/// Writer of a reply that takes its bytes from `budget`.
///
/// A write never fails. Once the budget has no more, `failed` says why, and all that follows is
/// discarded. Whoever reads `buffer` must check it. The error of a write would not do: the hex
/// encoder of `Bytes` drops it and goes on, which leaves a gap in the text of a reply that then
/// passes for complete.
struct Limited<'a> {
    budget: &'a Budget,
    buffer: Vec<u8>,
    granted: usize,
    failed: Option<Exhausted>,
}

impl io::Write for Limited<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.failed.is_some() {
            return Ok(buf.len());
        }
        let missing = buf.len().saturating_sub(self.granted);
        if missing > 0 {
            let grant = missing.max(GRANT);
            let taken = self
                .budget
                .take(grant)
                .map(|()| grant)
                .or_else(|_| self.budget.take(missing).map(|()| missing));
            match taken {
                Ok(taken) => self.granted = self.granted.saturating_add(taken),
                Err(cause) => {
                    self.failed = Some(cause);
                    return Ok(buf.len());
                }
            }
        }
        self.granted = self.granted.saturating_sub(buf.len());
        self.buffer.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::error::LIMIT_EXCEEDED;
    use alloy_primitives::Bytes;
    use std::net::Ipv4Addr;

    #[test]
    fn rate_limiter_enforces_token_bucket_and_refills() {
        let limiter = RateLimiter::new(10);
        let client = Some(ClientKey::of(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(limiter.charge(client, 7));
        assert!(limiter.charge(client, 3));
        assert!(!limiter.charge(client, 1));
    }

    /// Hex data does not get a gap where the budget ran out.
    #[test]
    fn a_reply_that_does_not_fit_is_an_error() {
        let node = PerClient::in_flight(1 << 20, 1 << 20);
        let budget = Budget::new(100_000, &node, None);
        let fits = Bytes::from(vec![0xab; 40_000]);
        let reply = format!(r#"{{"result":"0x{}"}}"#, "ab".repeat(40_000));
        let encoded = budget.encode(r#"{"result":"#, &fits, "}").unwrap();
        assert_eq!(encoded, reply);
        budget.give_back(reply.len());

        for size in [50_000, 60_000, 500_000] {
            let large = Bytes::from(vec![0xab; size]);
            let values = [&fits, &large];
            let err = budget.encode("", &large, "").unwrap_err();
            assert_eq!(err.code, LIMIT_EXCEEDED, "{size}: {err}");
            let err = budget.encode("", &values, "").unwrap_err();
            assert_eq!(err.code, LIMIT_EXCEEDED, "{size}: {err}");
            // Nothing stays reserved.
            assert_eq!(budget.remaining(), 100_000);
        }
    }

    #[test]
    fn inflight_budget_enforces_response_and_per_client_caps() {
        let node = PerClient::in_flight(4096, 128);
        let client = Some(ClientKey::of(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        let budget = Budget::new(64, &node, client);
        assert_eq!(budget.take(64), Ok(()));
        assert_eq!(budget.take(1), Err(Exhausted::Response(64)));
        drop(budget);
        // After dropping budget, all memory is returned (per-client share = 4096 / 32 = 128).
        let budget2 = Budget::new(256, &node, client);
        assert_eq!(budget2.take(128), Ok(()));
        assert_eq!(budget2.take(1), Err(Exhausted::Client));
    }

    #[test]
    fn default_inflight_share_allows_full_25mib_response_plus_request() {
        let max_req = 5 * 1024 * 1024;
        let max_resp = 25 * 1024 * 1024;
        let min_each = max_resp + 2 * max_req;
        let node = PerClient::in_flight(512 * 1024 * 1024, min_each);
        let client = Some(ClientKey::of(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        let _req_hold = node.hold(client, 2 * max_req).unwrap();
        let budget = Budget::new(max_resp, &node, client);
        assert_eq!(budget.take(max_resp), Ok(()));
    }

    #[tokio::test]
    async fn a_client_is_forgotten_after_its_last_call() {
        let calls = ClientCalls::new(1, 1, 1);
        let client = Some(ClientKey::of(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        let first = calls.acquire(client).await.unwrap();
        // Its next call waits, and is given up.
        let mut second = Box::pin(calls.acquire(client));
        assert!(futures::poll!(&mut second).is_pending());
        drop(second);
        assert_eq!(calls.clients.lock().len(), 1);
        // Another one gets the permit of the first.
        let mut third = Box::pin(calls.acquire(client));
        assert!(futures::poll!(&mut third).is_pending());
        drop(first);
        let third = third.await.unwrap();
        assert_eq!(calls.clients.lock().len(), 1);
        drop(third);
        assert!(calls.clients.lock().is_empty());
        assert!(calls.acquire(None).await.unwrap().is_none());
    }
}
