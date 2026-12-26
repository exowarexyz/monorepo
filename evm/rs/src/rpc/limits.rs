//! Per-client and server-wide JSON-RPC limits: rate limiting, in-flight byte budgets,
//! connection caps, simulation concurrency, and streaming response serialization budgets.

use crate::{
    logs::{LogReservation, ReserveRejected},
    rpc::error::{RpcError, RpcResult},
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
    pub(crate) fn grow(&mut self, extra: usize) -> Result<(), Exhausted> {
        if extra == 0 {
            return Ok(());
        }
        self.owner.take(self.client, extra)?;
        self.amount = self.amount.saturating_add(extra);
        Ok(())
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.owner.give_back(self.client, self.amount);
    }
}

#[derive(Debug)]
pub(crate) struct ClientSemaphores {
    permits: usize,
    clients: Mutex<HashMap<ClientKey, Arc<Semaphore>>>,
}

#[derive(Debug)]
struct SemaphoreEntryGuard {
    owner: Arc<ClientSemaphores>,
    client: ClientKey,
    active: bool,
}

impl Drop for SemaphoreEntryGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let mut clients = self.owner.clients.lock();
        if clients
            .get(&self.client)
            .is_some_and(|semaphore| Arc::strong_count(semaphore) == 1)
        {
            clients.remove(&self.client);
        }
    }
}

#[derive(Debug)]
pub(crate) struct ClientPermit {
    owner: Arc<ClientSemaphores>,
    client: ClientKey,
    permit: Option<OwnedSemaphorePermit>,
}

impl ClientSemaphores {
    pub(crate) fn new(permits: usize) -> Arc<Self> {
        Arc::new(Self {
            permits: permits.max(1),
            clients: Mutex::default(),
        })
    }

    pub(crate) async fn acquire(
        self: &Arc<Self>,
        client: Option<ClientKey>,
    ) -> RpcResult<Option<ClientPermit>> {
        let Some(client) = client else {
            return Ok(None);
        };
        let mut guard = SemaphoreEntryGuard {
            owner: Arc::clone(self),
            client,
            active: true,
        };
        let semaphore = Arc::clone(
            self.clients
                .lock()
                .entry(client)
                .or_insert_with(|| Arc::new(Semaphore::new(self.permits))),
        );
        let permit = semaphore
            .acquire_owned()
            .await
            .map_err(|_| RpcError::server("server is shutting down"))?;
        guard.active = false;
        Ok(Some(ClientPermit {
            owner: Arc::clone(self),
            client,
            permit: Some(permit),
        }))
    }
}

impl Drop for ClientPermit {
    fn drop(&mut self) {
        let mut clients = self.owner.clients.lock();
        drop(self.permit.take());
        if clients
            .get(&self.client)
            .is_some_and(|semaphore| Arc::strong_count(semaphore) == 1)
        {
            clients.remove(&self.client);
        }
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
        Self::limit(match cause {
            Exhausted::Response(max) => {
                format!("response exceeds {max} bytes; narrow the request")
            }
            Exhausted::Client => {
                "too many large requests and responses in flight for this client; read the responses and retry".into()
            }
            Exhausted::Node => {
                "server busy: too many large requests and responses in flight; retry".into()
            }
        })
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

    pub(crate) const fn max(&self) -> usize {
        self.max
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
        self.encode_with_credit_and_granted(prefix, value, suffix, credit, 0)
    }

    pub(crate) fn encode_with_credit_and_granted<T: Serialize + ?Sized>(
        &self,
        prefix: &str,
        value: &T,
        suffix: &str,
        credit: usize,
        granted: usize,
    ) -> RpcResult<(String, usize)> {
        let mut writer = Limited {
            budget: self,
            buffer: Vec::new(),
            granted: credit.saturating_add(granted),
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

/// Shared byte reservation bridged into [`Reader::get_logs_reserved`](crate::Reader::get_logs_reserved)
/// so parallel log queries in a batch share one response/client/server memory budget.
#[derive(Debug)]
pub(crate) struct LogBudget {
    budget: Arc<Budget>,
    credit_loan: AtomicUsize,
    credit_used: AtomicUsize,
    reserved: AtomicUsize,
    credit_return: Option<Arc<AtomicUsize>>,
}

impl LogBudget {
    pub(crate) fn with_credit_loan(
        budget: &Arc<Budget>,
        loan: usize,
        credit_return: Arc<AtomicUsize>,
    ) -> Self {
        Self {
            budget: Arc::clone(budget),
            credit_loan: AtomicUsize::new(loan),
            credit_used: AtomicUsize::new(0),
            reserved: AtomicUsize::new(0),
            credit_return: Some(credit_return),
        }
    }

    fn credit_remaining(&self) -> usize {
        self.credit_loan
            .load(Ordering::Acquire)
            .saturating_sub(self.credit_used.load(Ordering::Acquire))
    }

    pub(crate) fn take_reserved(&self, bytes: usize) -> usize {
        let mut taken = 0usize;
        let _ = self
            .reserved
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                let take = current.min(bytes);
                taken = take;
                Some(current.saturating_sub(take))
            });
        taken
    }

    pub(crate) fn reclaim_loan(&self) -> usize {
        self.credit_used.store(0, Ordering::Release);
        self.credit_loan.swap(0, Ordering::AcqRel)
    }

    pub(crate) fn release(&self) {
        let leftover = self.reserved.swap(0, Ordering::AcqRel);
        if leftover > 0 {
            self.budget.give_back(leftover);
        }
    }
}

impl LogReservation for LogBudget {
    fn reserve(&self, bytes: usize) -> Result<(), ReserveRejected> {
        let loan = self.credit_loan.load(Ordering::Acquire);
        let mut from_credit = 0usize;
        let _ = self
            .credit_used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                let avail = loan.saturating_sub(used);
                let take = avail.min(bytes);
                from_credit = take;
                Some(used.saturating_add(take))
            });
        let extra = bytes.saturating_sub(from_credit);
        if extra > 0 {
            if let Err(cause) = self.budget.take(extra) {
                if from_credit > 0 {
                    self.credit_used.fetch_sub(from_credit, Ordering::AcqRel);
                }
                return Err(match cause {
                    Exhausted::Response(max) => ReserveRejected::ResponseLimit { max },
                    Exhausted::Client | Exhausted::Node => {
                        ReserveRejected::InFlight(RpcError::from(cause).message)
                    }
                });
            }
            self.reserved.fetch_add(extra, Ordering::AcqRel);
        }
        Ok(())
    }

    fn remaining(&self) -> usize {
        self.budget
            .remaining()
            .saturating_add(self.credit_remaining())
    }

    fn limit(&self) -> usize {
        self.budget.max()
    }
}

impl Drop for LogBudget {
    fn drop(&mut self) {
        self.release();
        let loan = self.reclaim_loan();
        if loan > 0 {
            if let Some(target) = &self.credit_return {
                target.fetch_add(loan, Ordering::AcqRel);
            }
        }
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
}
