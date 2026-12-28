//! Installed JSON-RPC filters (`eth_newFilter`, `eth_newBlockFilter`,
//! `eth_newPendingTransactionFilter`) with per-client quotas and idle expiration.

use crate::rpc::{
    error::{RpcError, RpcResult},
    limits::{ClientKey, Shares},
    metrics::Limit,
};
use alloy_primitives::{B256, U256};
use alloy_rpc_types_eth::Filter;
use parking_lot::Mutex;
use rand::TryRng as _;
use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{
    broadcast::{self, error::TryRecvError},
    Mutex as AsyncMutex,
};

#[derive(Debug)]
pub(crate) enum Kind {
    Blocks { next: u64 },
    Logs { filter: Box<Filter>, next: u64 },
    Pending { hashes: Arc<Mutex<PendingHashes>> },
}

impl Kind {
    pub(crate) fn pending(hashes: broadcast::Receiver<B256>) -> Self {
        let hashes = PendingHashes {
            channel: hashes,
            taken: Vec::new(),
            missed: 0,
        };
        Self::Pending {
            hashes: Arc::new(Mutex::new(hashes)),
        }
    }
}

/// Hashes that a filter for pending transactions has not reported yet.
#[derive(Debug)]
pub(crate) struct PendingHashes {
    channel: broadcast::Receiver<B256>,
    /// Out of the channel, but in no reply yet.
    taken: Vec<B256>,
    /// How many the channel dropped after those in `taken`.
    missed: u64,
}

impl PendingHashes {
    /// The next hashes, at most `max` and [`MAX_PENDING`]. They stay the next ones until
    /// [`Self::reported`]. If the channel dropped some before them, returns how many instead, until
    /// [`Self::told`].
    pub(crate) fn next(&mut self, max: usize) -> Result<&[B256], u64> {
        let max = max.min(MAX_PENDING);
        while self.taken.len() < max && self.missed == 0 {
            match self.channel.try_recv() {
                Ok(hash) => self.taken.push(hash),
                Err(TryRecvError::Lagged(missed)) => self.missed = missed,
                Err(TryRecvError::Empty | TryRecvError::Closed) => break,
            }
        }
        if self.taken.is_empty() && self.missed > 0 {
            return Err(self.missed);
        }
        Ok(&self.taken[..self.taken.len().min(max)])
    }

    /// Forgets the next `count` hashes, which a reply has.
    pub(crate) fn reported(&mut self, count: usize) {
        self.taken.drain(..count);
        if self.taken.is_empty() {
            // Give the memory back.
            self.taken = Vec::new();
        }
    }

    /// Goes on after the gap, which a reply has.
    pub(crate) const fn told(&mut self) {
        self.missed = 0;
    }
}

#[derive(Debug)]
struct Installed {
    kind: Kind,
    polled: Instant,
    owner: Option<ClientKey>,
    poll_lock: Arc<AsyncMutex<()>>,
}

#[derive(Debug)]
pub(crate) enum Poll {
    Blocks { next: u64 },
    Logs { filter: Box<Filter>, next: u64 },
    Pending(Arc<Mutex<PendingHashes>>),
}

const SWEEP_EVERY: Duration = Duration::from_secs(1);
/// Most hashes of pending transactions that one poll reports.
const MAX_PENDING: usize = 10_000;

#[derive(Debug)]
struct Table {
    filters: HashMap<U256, Installed>,
    per_owner: Shares,
    swept: Instant,
}

impl Table {
    fn remove(&mut self, id: &U256) -> Option<Installed> {
        let removed = self.filters.remove(id)?;
        if let Some(owner) = removed.owner {
            self.per_owner.give_back(owner, 1);
        }
        Some(removed)
    }

    fn polled(&mut self, id: &U256, timeout: Duration) -> RpcResult<&mut Installed> {
        if self
            .filters
            .get(id)
            .is_some_and(|filter| filter.polled.elapsed() >= timeout)
        {
            self.remove(id);
        }
        let filter = self
            .filters
            .get_mut(id)
            .ok_or_else(|| RpcError::server("filter not found"))?;
        filter.polled = Instant::now();
        Ok(filter)
    }
}

#[derive(Debug)]
pub(crate) struct Filters {
    table: Mutex<Table>,
    max: usize,
    max_per_owner: usize,
    timeout: Duration,
}

impl Filters {
    pub(crate) fn new(max: usize, max_per_owner: usize, timeout: Duration) -> Self {
        let table = Table {
            filters: HashMap::new(),
            per_owner: Shares::default(),
            swept: Instant::now(),
        };
        Self {
            table: Mutex::new(table),
            max,
            max_per_owner,
            timeout,
        }
    }

    fn sweep(&self, table: &mut Table) {
        let now = Instant::now();
        if now.saturating_duration_since(table.swept) < SWEEP_EVERY {
            return;
        }
        table.swept = now;
        let timeout = self.timeout;
        let expired: Vec<U256> = table
            .filters
            .iter()
            .filter(|(_, filter)| now.saturating_duration_since(filter.polled) >= timeout)
            .map(|(id, _)| *id)
            .collect();
        for id in expired {
            table.remove(&id);
        }
    }

    pub(crate) fn install(&self, owner: Option<ClientKey>, kind: Kind) -> RpcResult<U256> {
        let id = fresh_id()?;
        let mut table = self.table.lock();
        self.sweep(&mut table);
        if table.filters.len() >= self.max {
            return Err(RpcError::refused(
                Limit::Filters,
                "too many installed filters",
            ));
        }
        if owner.is_some_and(|owner| !table.per_owner.take(owner, 1, self.max_per_owner)) {
            return Err(RpcError::refused(
                Limit::Filters,
                "too many installed filters for this client; uninstall some",
            ));
        }
        table.filters.insert(
            id,
            Installed {
                kind,
                polled: Instant::now(),
                owner,
                poll_lock: Arc::new(AsyncMutex::new(())),
            },
        );
        Ok(id)
    }

    pub(crate) fn uninstall(&self, id: U256) -> bool {
        self.table.lock().remove(&id).is_some()
    }

    /// Returns the per-filter async mutex so concurrent `eth_getFilterChanges` calls serialize
    /// without returning duplicate blocks or logs.
    pub(crate) fn poll_lock(&self, id: U256) -> RpcResult<Arc<AsyncMutex<()>>> {
        let mut table = self.table.lock();
        self.sweep(&mut table);
        Ok(Arc::clone(&table.polled(&id, self.timeout)?.poll_lock))
    }

    pub(crate) fn poll(&self, id: U256) -> RpcResult<Poll> {
        let mut table = self.table.lock();
        self.sweep(&mut table);
        Ok(match &mut table.polled(&id, self.timeout)?.kind {
            Kind::Blocks { next } => Poll::Blocks { next: *next },
            Kind::Logs { filter, next } => Poll::Logs {
                filter: filter.clone(),
                next: *next,
            },
            Kind::Pending { hashes } => Poll::Pending(Arc::clone(hashes)),
        })
    }

    pub(crate) fn log_filter(&self, id: U256) -> RpcResult<Filter> {
        match &self.table.lock().polled(&id, self.timeout)?.kind {
            Kind::Logs { filter, .. } => Ok(filter.as_ref().clone()),
            Kind::Blocks { .. } | Kind::Pending { .. } => Err(RpcError::server("filter not found")),
        }
    }

    pub(crate) fn advance(&self, id: U256, to: u64) {
        if let Some(filter) = self.table.lock().filters.get_mut(&id) {
            match &mut filter.kind {
                Kind::Blocks { next } | Kind::Logs { next, .. } => *next = (*next).max(to),
                Kind::Pending { .. } => {}
            }
        }
    }
}

pub(crate) fn check_size(
    filter: &Filter,
    max_addresses: usize,
    max_topics: usize,
) -> RpcResult<()> {
    if filter.address.len() > max_addresses {
        return Err(RpcError::invalid_params(format!(
            "filter lists {} addresses; at most {max_addresses} are allowed",
            filter.address.len()
        )));
    }
    if let Some(topics) = filter
        .topics
        .iter()
        .find(|topics| topics.len() > max_topics)
    {
        return Err(RpcError::invalid_params(format!(
            "filter lists {} values for one topic; at most {max_topics} are allowed",
            topics.len()
        )));
    }
    Ok(())
}

pub(crate) fn fresh_id() -> RpcResult<U256> {
    let mut id = [0u8; 32];
    let (_, random) = id.split_at_mut(16);
    rand::rngs::SysRng
        .try_fill_bytes(random)
        .map_err(RpcError::internal)?;
    Ok(U256::from_be_bytes(id))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A filter keeps no memory of what it has reported.
    #[test]
    fn pages_of_pending_transactions_are_small() {
        let (sender, hashes) = broadcast::channel(MAX_PENDING * 4);
        for _ in 0..MAX_PENDING + 1 {
            sender.send(B256::ZERO).unwrap();
        }
        let Kind::Pending { hashes } = Kind::pending(hashes) else {
            unreachable!();
        };
        let mut hashes = hashes.lock();
        for page in [MAX_PENDING, 1, 0] {
            assert_eq!(hashes.next(usize::MAX).unwrap().len(), page);
            hashes.reported(page);
            assert_eq!(hashes.taken.capacity(), 0);
        }
    }
}
