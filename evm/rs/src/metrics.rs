//! Counts and histograms that cost a few atomic additions to record.
//!
//! Whoever does the work keeps the counts of it. They are read and encoded only when somebody asks,
//! by the collector of a server:
//!
//! ```text
//! Store         requests by kind
//! Memory        lookups of recent blocks
//! Caches        lookups of code and of state at the head, runs of calls
//! rpc::Metrics  requests by method, refusals, calls         -> all of them, on a scrape
//! ```

use prometheus_client::encoding::{MetricEncoder, NoLabelSet};
use std::{
    fmt,
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};

/// Microseconds in a second.
const MICROS: f64 = 1e6;

/// Bounds for how long something took, in microseconds. The most are where one Store request usually
/// is. The last is the default timeout of a request.
const LATENCY: [u64; 13] = [
    50, 200, 1_000, 2_500, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 1_000_000, 5_000_000,
    30_000_000,
];

/// Counts of values by size, and their sum.
///
/// The histogram of `prometheus_client` takes a lock for each value. This one does not. So a scrape
/// can see a value in the buckets but not in the sum, or in the sum but not in the buckets.
#[derive(Debug)]
pub(crate) struct Histogram<const N: usize> {
    /// Largest value of each bucket, in ascending order.
    bounds: [u64; N],
    counts: [AtomicU64; N],
    /// Values over the last bound.
    over: AtomicU64,
    sum: AtomicU64,
}

impl<const N: usize> Histogram<N> {
    pub(crate) const fn new(bounds: [u64; N]) -> Self {
        Self {
            bounds,
            counts: [const { AtomicU64::new(0) }; N],
            over: AtomicU64::new(0),
            sum: AtomicU64::new(0),
        }
    }

    pub(crate) fn observe(&self, value: u64) {
        let bucket = self.bounds.partition_point(|bound| *bound < value);
        let count = self.counts.get(bucket).unwrap_or(&self.over);
        count.fetch_add(1, Ordering::Relaxed);
        self.sum.fetch_add(value, Ordering::Relaxed);
    }

    /// Sum of all values.
    pub(crate) fn sum(&self) -> u64 {
        self.sum.load(Ordering::Relaxed)
    }

    pub(crate) fn is_empty(&self) -> bool {
        let mut counts = self.counts.iter().chain([&self.over]);
        counts.all(|count| count.load(Ordering::Relaxed) == 0)
    }

    /// Encodes the values in a unit that is `scale` times as large as theirs.
    pub(crate) fn encode(&self, mut encoder: MetricEncoder<'_>, scale: f64) -> fmt::Result {
        let bounds = self.bounds.iter().map(|bound| *bound as f64 / scale);
        let counts = self.counts.iter().chain([&self.over]);
        let counts = counts.map(|count| count.load(Ordering::Relaxed));
        // The encoder takes the largest number for infinity.
        let buckets: Vec<_> = bounds.chain([f64::MAX]).zip(counts).collect();
        let count = buckets.iter().map(|(_, count)| count).sum();
        let sum = self.sum() as f64 / scale;
        encoder.encode_histogram::<NoLabelSet>(sum, count, &buckets, None)
    }
}

/// How long some work took each time.
#[derive(Debug)]
pub(crate) struct Latency(Histogram<{ LATENCY.len() }>);

impl Default for Latency {
    fn default() -> Self {
        Self(Histogram::new(LATENCY))
    }
}

impl Latency {
    /// Measures until the timer is dropped, so work that is given up counts too.
    pub(crate) fn start(&self) -> Timer<'_> {
        Timer {
            latency: self,
            started: Instant::now(),
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Encodes the times in seconds.
    pub(crate) fn encode(&self, encoder: MetricEncoder<'_>) -> fmt::Result {
        self.0.encode(encoder, MICROS)
    }
}

/// See [`Latency::start`].
#[derive(Debug)]
pub(crate) struct Timer<'a> {
    latency: &'a Latency,
    started: Instant,
}

impl Drop for Timer<'_> {
    fn drop(&mut self) {
        let micros = self.started.elapsed().as_micros();
        let micros = u64::try_from(micros).unwrap_or(u64::MAX);
        self.latency.0.observe(micros);
    }
}

/// How often something that was needed was in memory.
#[derive(Debug, Default)]
pub(crate) struct Lookups {
    hits: AtomicU64,
    misses: AtomicU64,
}

impl Lookups {
    pub(crate) fn add(&self, hits: u64, misses: u64) {
        for (count, new) in [(&self.hits, hits), (&self.misses, misses)] {
            if new > 0 {
                count.fetch_add(new, Ordering::Relaxed);
            }
        }
    }

    /// Counts one lookup.
    pub(crate) fn count(&self, hit: bool) {
        self.add(hit.into(), (!hit).into());
    }

    /// Hits and misses.
    pub(crate) fn get(&self) -> (u64, u64) {
        let read = |count: &AtomicU64| count.load(Ordering::Relaxed);
        (read(&self.hits), read(&self.misses))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prometheus_client::{
        collector::Collector,
        encoding::{text, DescriptorEncoder},
        metrics::MetricType,
        registry::Registry,
    };

    /// Encodes its values in a unit that is twice theirs.
    #[derive(Debug)]
    struct Halves(Histogram<3>);

    impl Collector for Halves {
        fn encode(&self, mut encoder: DescriptorEncoder<'_>) -> fmt::Result {
            let family = encoder.encode_descriptor("halves", "H.", None, MetricType::Histogram)?;
            self.0.encode(family, 2.0)
        }
    }

    /// A bound is part of its bucket. In the output, a bucket also counts the values below it.
    #[test]
    fn values_go_to_the_first_bucket_that_holds_them() {
        let histogram = Histogram::new([0, 1, 5]);
        assert!(histogram.is_empty());
        for value in [0, 1, 2, 5, 6, 1_000] {
            histogram.observe(value);
        }
        assert_eq!(histogram.sum(), 1_014);
        assert!(!histogram.is_empty());
        let mut registry = Registry::default();
        registry.register_collector(Box::new(Halves(histogram)));
        let mut output = String::new();
        text::encode(&mut output, &registry).unwrap();
        let expected = [
            "# HELP halves H.",
            "# TYPE halves histogram",
            "halves_sum 507.0",
            "halves_count 6",
            r#"halves_bucket{le="0.0"} 1"#,
            r#"halves_bucket{le="0.5"} 2"#,
            r#"halves_bucket{le="2.5"} 4"#,
            r#"halves_bucket{le="+Inf"} 6"#,
            "# EOF\n",
        ];
        assert_eq!(output, expected.join("\n"));

        // A value over every bound is a value too.
        let histogram = Histogram::new([0]);
        histogram.observe(1);
        assert!(!histogram.is_empty());
    }

    #[test]
    fn latency_is_measured_until_the_timer_is_dropped() {
        assert!(LATENCY.is_sorted());
        let latency = Latency::default();
        let timer = latency.start();
        assert!(latency.is_empty());
        drop(timer);
        assert!(!latency.is_empty());
    }
}
