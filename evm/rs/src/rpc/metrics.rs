//! Metrics of a server: what is counted for each request, and the collector that encodes this and what
//! the reader counts.
//!
//! A scrape reads only memory. It never asks the Store.

use crate::{
    execution::ExecutionRules,
    metrics::{Histogram, Latency, Timer},
    rpc::{
        error::{Cause, RpcError},
        methods::{self, RESERVED_WS_METHODS},
        Inner, RpcExtensions, RpcServer,
    },
};
use prometheus_client::{
    collector::Collector,
    encoding::{DescriptorEncoder, NoLabelSet},
    metrics::{gauge::Gauge, MetricType},
    registry::{Registry, Unit},
};
use std::{
    collections::BTreeMap,
    fmt,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Weak,
    },
};

/// Label of a method that the server does not know, and of a request that names none.
const OTHER: &str = "other";

/// Store requests of one request. Most take a few. A replay, or a call that reads one value after
/// another, can take hundreds.
const STORE_REQUESTS: [u64; 9] = [0, 1, 2, 3, 5, 10, 30, 100, 1_000];

/// A limit that refuses requests. The label is the name of its setting in
/// [`RpcConfig`](crate::RpcConfig), if it has one there.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Limit {
    Rate,
    RequestBytes,
    Batch,
    /// Of all clients, or the part of one.
    InFlightBytes,
    ResponseBytes,
    LogBlocks,
    LogResults,
    /// [`MAX_LOG_CANDIDATES`](crate::MAX_LOG_CANDIDATES), which is not a setting.
    LogCandidates,
    /// The one of [`Reader::with_log_memory`](crate::Reader::with_log_memory).
    LogMemory,
    TraceBlocks,
    /// The places in the simulation pool.
    Simulations,
    Filters,
    Subscriptions,
    WebSockets,
    Connections,
}

/// Every [`Limit`] with its label, in the order of the enum.
const LIMITS: [(Limit, &str); Limit::Connections as usize + 1] = [
    (Limit::Rate, "rate_limit_per_sec"),
    (Limit::RequestBytes, "max_request_bytes"),
    (Limit::Batch, "max_batch"),
    (Limit::InFlightBytes, "max_inflight_bytes"),
    (Limit::ResponseBytes, "max_response_bytes"),
    (Limit::LogBlocks, "max_log_blocks"),
    (Limit::LogResults, "max_log_results"),
    (Limit::LogCandidates, "max_log_candidates"),
    (Limit::LogMemory, "log_memory"),
    (Limit::TraceBlocks, "max_trace_blocks"),
    (Limit::Simulations, "max_simulation_queue"),
    (Limit::Filters, "max_filters"),
    (Limit::Subscriptions, "max_subscriptions"),
    (Limit::WebSockets, "max_websockets"),
    (Limit::Connections, "max_connections"),
];

/// The requests for one method.
#[derive(Debug)]
struct Method {
    latency: Latency,
    store_requests: Histogram<{ STORE_REQUESTS.len() }>,
    failed: AtomicU64,
}

impl Default for Method {
    fn default() -> Self {
        Self {
            latency: Latency::default(),
            store_requests: Histogram::new(STORE_REQUESTS),
            failed: AtomicU64::new(0),
        }
    }
}

/// What a server counts itself.
#[derive(Debug)]
pub(crate) struct Metrics {
    /// By label: one for each method that the server knows, and one for [`OTHER`]. No request can add
    /// one.
    methods: BTreeMap<&'static str, Method>,
    /// One for each of [`LIMITS`].
    refused: [AtomicU64; LIMITS.len()],
    /// Calls and replays that were admitted, or wait for that, and have not ended.
    calls: Gauge,
}

impl Metrics {
    /// Counts for the built-in methods, and for those that the server was built with, by the names in
    /// `registered`.
    pub(crate) fn new(registered: impl IntoIterator<Item = &'static str>) -> Self {
        let builtin = methods::ALL.iter().map(|(name, _)| *name);
        let builtin = builtin.chain(RESERVED_WS_METHODS.iter().copied());
        let names = builtin.chain(registered).chain([OTHER]);
        Self {
            methods: names.map(|name| (name, Method::default())).collect(),
            refused: [const { AtomicU64::new(0) }; LIMITS.len()],
            calls: Gauge::default(),
        }
    }

    /// Starts a request for `method`, or for one that the server does not serve. It counts its Store
    /// requests in `store_requests`.
    pub(crate) fn serve<'a>(
        &'a self,
        method: Option<&str>,
        store_requests: &'a AtomicU64,
    ) -> Served<'a> {
        let method = method.and_then(|method| self.methods.get(method));
        let method = method.unwrap_or_else(|| &self.methods[OTHER]);
        Served {
            metrics: self,
            method,
            store_requests,
            _timer: method.latency.start(),
        }
    }

    pub(crate) fn refuse(&self, limit: Limit) {
        self.refused[limit as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// Counts a request that is answered with `error` before its method is known, if a limit refused
    /// it.
    pub(crate) fn refuse_with(&self, error: &RpcError) {
        if let Cause::Limit(limit) = error.cause() {
            self.refuse(limit);
        }
    }

    /// Counts a request that is answered with `refusal` because the answer `error` did not fit, if a
    /// limit refused it. A request that a limit had refused before is not refused twice.
    pub(crate) fn refuse_instead(&self, error: &RpcError, refusal: &RpcError) {
        if !matches!(error.cause(), Cause::Limit(_)) {
            self.refuse_with(refusal);
        }
    }

    /// Counts a call or a replay until the guard is dropped.
    pub(crate) fn call(&self) -> CallGuard {
        self.calls.inc();
        CallGuard(self.calls.clone())
    }
}

/// A request that is being served. Counts it when dropped, so one that its client gave up on counts
/// too.
#[derive(Debug)]
pub(crate) struct Served<'a> {
    metrics: &'a Metrics,
    method: &'a Method,
    store_requests: &'a AtomicU64,
    _timer: Timer<'a>,
}

impl Served<'_> {
    /// Counts the request as failed or refused, unless `error` is due to what it asks for.
    pub(crate) fn end_with(&self, error: &RpcError) {
        match error.cause() {
            Cause::Request => {}
            Cause::Server => {
                self.method.failed.fetch_add(1, Ordering::Relaxed);
            }
            Cause::Limit(limit) => self.metrics.refuse(limit),
        }
    }
}

impl Drop for Served<'_> {
    fn drop(&mut self) {
        let requests = self.store_requests.load(Ordering::Relaxed);
        self.method.store_requests.observe(requests);
    }
}

/// See [`Metrics::call`].
#[derive(Debug)]
pub(crate) struct CallGuard(Gauge);

impl Drop for CallGuard {
    fn drop(&mut self) {
        self.0.dec();
    }
}

impl<R: ExecutionRules, X: RpcExtensions> RpcServer<R, X> {
    /// Adds the metrics of this server to `registry`, which gives their names a prefix if it has one.
    /// Call it once.
    ///
    /// The registry does not keep the server alive. Without the server, it has none of these metrics.
    /// Reads and calls that others make with a clone of the server's [`Reader`](crate::Reader) count
    /// too. The README lists the metrics.
    pub fn register_metrics(&self, registry: &mut Registry) {
        let scrape = Scrape(Arc::downgrade(&self.inner));
        registry.register_collector(Box::new(scrape));
    }
}

/// Encodes the metrics of a server.
struct Scrape<R: ExecutionRules, X: RpcExtensions>(Weak<Inner<R, X>>);

impl<R: ExecutionRules, X: RpcExtensions> fmt::Debug for Scrape<R, X> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scrape").finish_non_exhaustive()
    }
}

impl<R: ExecutionRules, X: RpcExtensions> Collector for Scrape<R, X> {
    fn encode(&self, mut encoder: DescriptorEncoder<'_>) -> fmt::Result {
        let Some(server) = self.0.upgrade() else {
            return Ok(());
        };
        let encoder = &mut encoder;
        encode_requests(encoder, &server.metrics)?;
        encode_store(encoder, &server)?;
        encode_head(encoder, &server)?;
        encode_lookups(encoder, &server)?;
        encode_calls(encoder, &server)
    }
}

fn load(count: &AtomicU64) -> u64 {
    count.load(Ordering::Relaxed)
}

fn encode_requests(encoder: &mut DescriptorEncoder<'_>, metrics: &Metrics) -> fmt::Result {
    // A method has series once somebody asked for it.
    let methods = metrics.methods.iter().map(|(name, method)| (*name, method));
    let methods: Vec<_> = methods.filter(|(_, m)| !m.latency.is_empty()).collect();

    let mut family = encoder.encode_descriptor(
        "request_duration",
        "Time to answer a request, by method.",
        Some(&Unit::Seconds),
        MetricType::Histogram,
    )?;
    for (name, method) in &methods {
        method
            .latency
            .encode(family.encode_family(&[("method", *name)])?)?;
    }

    let mut family = encoder.encode_descriptor(
        "requests_failed",
        "Requests that the server could not answer, or not in time, by method.",
        None,
        MetricType::Counter,
    )?;
    for (name, method) in &methods {
        family
            .encode_family(&[("method", *name)])?
            .encode_counter::<NoLabelSet, _, u64>(&load(&method.failed), None)?;
    }

    let mut family = encoder.encode_descriptor(
        "request_store_requests",
        "Store requests made for a request, by method.",
        None,
        MetricType::Histogram,
    )?;
    for (name, method) in &methods {
        method
            .store_requests
            .encode(family.encode_family(&[("method", *name)])?, 1.0)?;
    }

    let mut family = encoder.encode_descriptor(
        "requests_refused",
        "Requests and connections refused, by the limit that refused them.",
        None,
        MetricType::Counter,
    )?;
    for ((_, limit), refused) in LIMITS.iter().zip(&metrics.refused) {
        family
            .encode_family(&[("limit", *limit)])?
            .encode_counter::<NoLabelSet, _, u64>(&load(refused), None)?;
    }
    Ok(())
}

fn encode_store<R: ExecutionRules, X: RpcExtensions>(
    encoder: &mut DescriptorEncoder<'_>,
    server: &Inner<R, X>,
) -> fmt::Result {
    let kinds = server.reader.store().stats().kinds();
    let mut family = encoder.encode_descriptor(
        "store_request_duration",
        "Time of a Store request with its retries, without the wait for a turn, by kind.",
        Some(&Unit::Seconds),
        MetricType::Histogram,
    )?;
    for (name, stats) in &kinds {
        stats
            .latency
            .encode(family.encode_family(&[("kind", *name)])?)?;
    }

    let mut family = encoder.encode_descriptor(
        "store_requests_failed",
        "Store requests that failed after all retries, by kind.",
        None,
        MetricType::Counter,
    )?;
    for (name, stats) in &kinds {
        family
            .encode_family(&[("kind", *name)])?
            .encode_counter::<NoLabelSet, _, u64>(&load(&stats.failed), None)?;
    }
    Ok(())
}

/// Encodes nothing while the server holds no head.
fn encode_head<R: ExecutionRules, X: RpcExtensions>(
    encoder: &mut DescriptorEncoder<'_>,
    server: &Inner<R, X>,
) -> fmt::Result {
    let Some((head, confirmed)) = server.reader.memory().confirmed() else {
        return Ok(());
    };
    encoder
        .encode_descriptor(
            "head_block_number",
            "Newest block that the server answers at.",
            None,
            MetricType::Gauge,
        )?
        .encode_gauge(&head.number)?;
    if let Some(header) = &head.header {
        encoder
            .encode_descriptor(
                "head_block_timestamp",
                "Time of the newest block, since the Unix epoch.",
                Some(&Unit::Seconds),
                MetricType::Gauge,
            )?
            .encode_gauge(&header.header.timestamp)?;
    }
    encoder
        .encode_descriptor(
            "head_confirmed_age",
            "Time since the head last moved, or the Store last had no newer one.",
            Some(&Unit::Seconds),
            MetricType::Gauge,
        )?
        .encode_gauge(&confirmed.elapsed().as_secs_f64())
}

fn encode_lookups<R: ExecutionRules, X: RpcExtensions>(
    encoder: &mut DescriptorEncoder<'_>,
    server: &Inner<R, X>,
) -> fmt::Result {
    let reader = &server.reader;
    let mut family = encoder.encode_descriptor(
        "memory_lookups",
        "Reads of recent blocks, state at the head, and code: from memory (hit) or the Store (miss).",
        None,
        MetricType::Counter,
    )?;
    for (memory, lookups) in [
        ("blocks", reader.memory().lookups()),
        ("state", reader.state_lookups()),
        ("code", reader.code_lookups()),
    ] {
        let (hits, misses) = lookups.get();
        for (result, count) in [("hit", hits), ("miss", misses)] {
            family
                .encode_family(&[("memory", memory), ("result", result)])?
                .encode_counter::<NoLabelSet, _, u64>(&count, None)?;
        }
    }
    Ok(())
}

fn encode_calls<R: ExecutionRules, X: RpcExtensions>(
    encoder: &mut DescriptorEncoder<'_>,
    server: &Inner<R, X>,
) -> fmt::Result {
    let calls = server.reader.calls();
    let family = encoder.encode_descriptor(
        "call_runs",
        "Runs of a call. It runs again when it has read what a run missed.",
        None,
        MetricType::Histogram,
    )?;
    calls.runs().encode(family, 1.0)?;
    encoder
        .encode_descriptor(
            "call_single_reads",
            "Values that calls and replays read one at a time.",
            None,
            MetricType::Counter,
        )?
        .encode_counter::<NoLabelSet, _, u64>(&calls.reads().single, None)?;

    // The two are not read at once, so a call that ends in between can be missing from `all`.
    let running = server.simulations.running();
    let all = usize::try_from(server.metrics.calls.get()).unwrap_or(0);
    let mut family = encoder.encode_descriptor(
        "calls",
        "Calls and replays that use the CPU (running), or wait for a turn or the Store (waiting).",
        None,
        MetricType::Gauge,
    )?;
    for (state, count) in [
        ("running", running),
        ("waiting", all.saturating_sub(running)),
    ] {
        family
            .encode_family(&[("state", state)])?
            .encode_gauge(&count)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::NAMESPACES;
    use std::collections::BTreeSet;

    /// Every method that these files name has a label, or else is one that the server only refuses.
    /// So a new method in them cannot count as `other` unseen.
    #[test]
    fn methods_that_are_answered_have_a_label() {
        let sources = [
            include_str!("eth.rs"),
            include_str!("debug.rs"),
            include_str!("server.rs"),
        ];
        // A name of a method is a whole string, in a namespace of the server.
        let is_method = |name: &&str| {
            name.split_once('_').is_some_and(|(namespace, method)| {
                let of_name = |c: char| c.is_alphanumeric() || c == '_';
                NAMESPACES.contains(&namespace) && method.chars().all(of_name)
            })
        };
        let strings = sources.iter().flat_map(|source| source.split('"'));
        let named: BTreeSet<_> = strings.filter(is_method).collect();
        let metrics = Metrics::new([]);
        let unlabeled = named
            .iter()
            .filter(|name| !metrics.methods.contains_key(**name));
        let refused = [
            "eth_sendTransaction",
            "eth_sign",
            "eth_signTransaction",
            "eth_signTypedData",
            "eth_signTypedData_v3",
            "eth_signTypedData_v4",
        ];
        assert_eq!(
            unlabeled.collect::<Vec<_>>(),
            refused.iter().collect::<Vec<_>>()
        );
    }

    #[test]
    fn a_refusal_counts_for_its_own_limit() {
        let metrics = Metrics::new([]);
        for (index, (limit, _)) in LIMITS.into_iter().enumerate() {
            metrics.refuse(limit);
            let counts = metrics.refused.each_ref().map(load);
            let expected: Vec<_> = (0..counts.len()).map(|at| u64::from(at <= index)).collect();
            assert_eq!(counts[..], expected, "{limit:?}");
        }
    }
}
