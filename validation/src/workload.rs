use crate::deterministic::GOLDEN_RATIO_64;
use anyhow::{ensure, Context};
use clap::ValueEnum;
use rand::{RngExt, SeedableRng};
use serde::{Deserialize, Serialize};
use std::{
    num::{NonZeroU64, NonZeroUsize},
    ops::Range,
    sync::Arc,
};

/// Default seed used when the caller does not provide one.
pub const DEFAULT_BENCH_RNG_SEED: u64 = 0x5eed_c0de;

/// Version of the deterministic operation-stream generator used in manifests.
///
/// Bump this when changing its seeded random stream or operation semantics.
/// Version 7 samples latest keys from the fixture and acknowledged writes in
/// the current worker's lane.
pub const WORKLOAD_GENERATOR_VERSION: u16 = 7;

/// Named workload mixes for benchmark operation selection.
#[derive(Copy, Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
#[value(rename_all = "kebab-case")]
pub enum Scenario {
    ReadHeavy,
    Balanced,
    WriteHeavy,
    ScanHeavy,
    IngestBurst,
}

/// Key-index distribution for read and scan operations.
#[derive(Copy, Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
#[value(rename_all = "lower")]
pub enum KeyDistribution {
    Uniform,
    Latest,
    Zipfian,
}

/// Ratios used to choose read, write, and scan operations.
#[derive(Copy, Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct WorkloadMix {
    /// Probability of issuing a point read.
    pub read_ratio: f64,
    /// Probability of issuing an ingest write.
    pub write_ratio: f64,
    /// Probability of issuing a range scan.
    pub scan_ratio: f64,
}

/// Validated logical workload description independent of command-line parsing.
#[derive(Copy, Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct WorkloadSpec {
    /// Operation mix used by every worker.
    pub mix: WorkloadMix,
    /// Maximum number of physical rows returned by a generated scan.
    pub scan_length: NonZeroUsize,
    /// Distribution used when selecting existing-key indexes.
    pub key_dist: KeyDistribution,
    /// Width of the recency window used by latest-biased sampling.
    pub latest_window: NonZeroU64,
    /// Probability of sampling from the latest window.
    pub latest_prob: f64,
    /// Skew parameter used by Zipfian sampling.
    pub zipf_theta: f64,
}

/// Logical operation emitted by a reproducible worker plan.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Operation {
    /// Point read of an inserted logical key index.
    Read { index: u64 },
    /// Forward range scan of up to `limit` physical rows starting at an
    /// inserted logical index's key.
    Scan { start: u64, limit: usize },
    /// Ingest write. The executor assigns its concrete index and reports the outcome.
    Write,
}

/// Deterministic per-worker operation stream.
pub struct WorkerPlan {
    rng: rand::rngs::StdRng,
    spec: WorkloadSpec,
    zipf_sampler: Option<Arc<ZipfSampler>>,

    // The execution shape maps prior write batches to their concrete keys.
    worker_id: u64,
    worker_count: u64,
    write_batch_size: u64,

    // Failed batches leave holes in the worker's allocated write sequence.
    successful_write_batches: Vec<u64>,
    next_write_batch: u64,
}

pub(crate) struct ZipfSampler {
    max_key_exclusive: u64,
    cdf: Vec<f64>,
}

struct SuccessfulWriteWindow {
    batch_indices: Range<usize>,
    first_write_number: u64,
    last_write_number: u64,
}

impl Scenario {
    /// Returns the default operation mix for a named scenario.
    pub const fn mix(self) -> WorkloadMix {
        match self {
            Self::ReadHeavy => WorkloadMix {
                read_ratio: 0.95,
                write_ratio: 0.05,
                scan_ratio: 0.00,
            },
            // Read-dominant with meaningful writes and a modest scan share, so the default mix
            // exercises every read path (point, ingest, range) rather than skipping scans.
            Self::Balanced => WorkloadMix {
                read_ratio: 0.67,
                write_ratio: 0.30,
                scan_ratio: 0.03,
            },
            Self::WriteHeavy => WorkloadMix {
                read_ratio: 0.20,
                write_ratio: 0.80,
                scan_ratio: 0.00,
            },
            Self::ScanHeavy => WorkloadMix {
                read_ratio: 0.40,
                write_ratio: 0.10,
                scan_ratio: 0.50,
            },
            Self::IngestBurst => WorkloadMix {
                read_ratio: 0.00,
                write_ratio: 1.00,
                scan_ratio: 0.00,
            },
        }
    }
}

impl WorkloadSpec {
    /// Constructs and validates a workload spec from normalized inputs.
    pub fn new(
        mix: WorkloadMix,
        scan_length: NonZeroUsize,
        key_dist: KeyDistribution,
        latest_window: NonZeroU64,
        latest_prob: f64,
        zipf_theta: f64,
    ) -> anyhow::Result<Self> {
        let spec = Self {
            mix,
            scan_length,
            key_dist,
            latest_window,
            latest_prob,
            zipf_theta,
        };
        spec.validate()?;
        Ok(spec)
    }

    /// Validates ratios and distribution parameters before execution.
    pub fn validate(&self) -> anyhow::Result<()> {
        ensure!(
            (0.0..=1.0).contains(&self.mix.read_ratio),
            "read_ratio must be in [0, 1]"
        );
        ensure!(
            (0.0..=1.0).contains(&self.mix.write_ratio),
            "write_ratio must be in [0, 1]"
        );
        ensure!(
            (0.0..=1.0).contains(&self.mix.scan_ratio),
            "scan_ratio must be in [0, 1]"
        );
        ensure!(
            (0.0..=1.0).contains(&self.latest_prob),
            "latest_prob must be in [0, 1]"
        );
        ensure!(
            self.zipf_theta > 0.0 && self.zipf_theta < 1.0,
            "zipf_theta must be in (0, 1)"
        );
        ensure!(
            approx_eq(
                self.mix.read_ratio + self.mix.write_ratio + self.mix.scan_ratio,
                1.0,
                1e-9,
            ),
            "invalid workload ratios: read+write+scan must equal 1.0"
        );
        Ok(())
    }
}

impl WorkerPlan {
    /// Creates a seeded worker stream from the run seed and worker id.
    pub fn new(
        seed: u64,
        worker_id: u64,
        spec: WorkloadSpec,
        worker_count: NonZeroUsize,
        write_batch_size: NonZeroUsize,
    ) -> Self {
        Self::with_zipf_sampler(seed, worker_id, spec, None, worker_count, write_batch_size)
    }

    pub(crate) fn with_zipf_sampler(
        seed: u64,
        worker_id: u64,
        spec: WorkloadSpec,
        zipf_sampler: Option<Arc<ZipfSampler>>,
        worker_count: NonZeroUsize,
        write_batch_size: NonZeroUsize,
    ) -> Self {
        Self {
            rng: worker_rng(seed, worker_id),
            spec,
            zipf_sampler,
            worker_id,
            worker_count: u64::try_from(worker_count.get()).unwrap_or(u64::MAX),
            write_batch_size: u64::try_from(write_batch_size.get()).unwrap_or(u64::MAX),
            successful_write_batches: Vec::new(),
            next_write_batch: 0,
        }
    }

    /// Records whether the backend acknowledged a generated write batch.
    ///
    /// Results must be reported in batch order.
    pub fn record_write_result(
        &mut self,
        batch_number: u64,
        succeeded: bool,
    ) -> anyhow::Result<()> {
        ensure!(
            batch_number == self.next_write_batch,
            "write batches must be reported in order"
        );
        self.next_write_batch = self
            .next_write_batch
            .checked_add(1)
            .context("write batch number overflow")?;

        if !succeeded {
            return Ok(());
        }

        let first_write_number = batch_number
            .checked_mul(self.write_batch_size)
            .context("write batch number overflow")?;
        first_write_number
            .checked_add(self.write_batch_size - 1)
            .context("write batch number overflow")?;
        self.successful_write_batches.push(batch_number);
        Ok(())
    }

    /// Emits the next logical operation for the current visible key range.
    ///
    /// Report each emitted write outcome before requesting another operation.
    pub fn next_operation(&mut self, max_key_exclusive: u64) -> Operation {
        let p = self.rng.random::<f64>();
        if p < self.spec.mix.read_ratio {
            return Operation::Read {
                index: self.sample_key_index(max_key_exclusive),
            };
        }

        if p < self.spec.mix.read_ratio + self.spec.mix.scan_ratio {
            let max_key_exclusive = max_key_exclusive.max(1);
            let start = self.sample_key_index(max_key_exclusive);

            return Operation::Scan {
                start,
                limit: self.spec.scan_length.get(),
            };
        }

        Operation::Write
    }

    fn prior_written_key_index(&self, initial_keys: u64, write_number: u64) -> Option<u64> {
        write_number
            .checked_mul(self.worker_count)
            .and_then(|offset| offset.checked_add(self.worker_id))
            .and_then(|offset| initial_keys.checked_add(offset))
    }

    const fn write_batch_first_write_number(&self, batch_number: u64) -> u64 {
        batch_number
            .checked_mul(self.write_batch_size)
            .expect("acknowledged write batch should be representable")
    }

    const fn write_batch_last_write_number(&self, batch_number: u64) -> u64 {
        self.write_batch_first_write_number(batch_number)
            .checked_add(self.write_batch_size - 1)
            .expect("acknowledged write batch should be representable")
    }

    fn first_prior_write_at_or_after(&self, initial_keys: u64, lower_bound: u64) -> Option<u64> {
        let first = initial_keys.checked_add(self.worker_id)?;
        if lower_bound <= first {
            return Some(0);
        }

        let delta = lower_bound - first;
        Some(delta.div_ceil(self.worker_count))
    }

    fn last_representable_write_number(&self, initial_keys: u64) -> Option<u64> {
        let first = initial_keys.checked_add(self.worker_id)?;
        Some((u64::MAX - first) / self.worker_count)
    }

    fn successful_write_window(
        &self,
        initial_keys: u64,
        lower_bound: u64,
    ) -> Option<SuccessfulWriteWindow> {
        let first_write_number = self.first_prior_write_at_or_after(initial_keys, lower_bound)?;
        let last_write_number = self.last_representable_write_number(initial_keys)?;
        let first_batch = self
            .successful_write_batches
            .partition_point(|&batch_number| {
                self.write_batch_last_write_number(batch_number) < first_write_number
            });
        let end_batch = self
            .successful_write_batches
            .partition_point(|&batch_number| {
                self.write_batch_first_write_number(batch_number) <= last_write_number
            });
        if first_batch >= end_batch {
            return None;
        }

        let first_write_number = first_write_number
            .max(self.write_batch_first_write_number(self.successful_write_batches[first_batch]));
        let last_write_number = last_write_number
            .min(self.write_batch_last_write_number(self.successful_write_batches[end_batch - 1]));
        if first_write_number > last_write_number {
            return None;
        }

        Some(SuccessfulWriteWindow {
            batch_indices: first_batch..end_batch,
            first_write_number,
            last_write_number,
        })
    }

    fn successful_write_count(&self, window: &SuccessfulWriteWindow) -> u64 {
        let first_batch = window.batch_indices.start;
        let last_batch = window.batch_indices.end - 1;
        if first_batch == last_batch {
            return window
                .last_write_number
                .saturating_sub(window.first_write_number)
                .saturating_add(1);
        }

        let first_count = self
            .write_batch_last_write_number(self.successful_write_batches[first_batch])
            - window.first_write_number
            + 1;
        let middle_batches = window.batch_indices.end - first_batch - 2;
        let middle_count = u64::try_from(middle_batches)
            .unwrap_or(u64::MAX)
            .saturating_mul(self.write_batch_size);
        let last_count = window.last_write_number
            - self.write_batch_first_write_number(self.successful_write_batches[last_batch])
            + 1;

        first_count
            .saturating_add(middle_count)
            .saturating_add(last_count)
    }

    fn successful_write_number_at(&self, window: &SuccessfulWriteWindow, choice: u64) -> u64 {
        let first_batch = window.batch_indices.start;
        let last_batch = window.batch_indices.end - 1;
        if first_batch == last_batch {
            return window.first_write_number + choice;
        }

        let first_count = self
            .write_batch_last_write_number(self.successful_write_batches[first_batch])
            - window.first_write_number
            + 1;
        if choice < first_count {
            return window.first_write_number + choice;
        }

        let choice = choice - first_count;
        let middle_batches = window.batch_indices.end - first_batch - 2;
        let middle_count = u64::try_from(middle_batches)
            .unwrap_or(u64::MAX)
            .saturating_mul(self.write_batch_size);
        if choice < middle_count {
            let batch_index = first_batch
                + 1
                + usize::try_from(choice / self.write_batch_size)
                    .expect("successful write batch index should fit");
            return self.write_batch_first_write_number(self.successful_write_batches[batch_index])
                + choice % self.write_batch_size;
        }

        self.write_batch_first_write_number(self.successful_write_batches[last_batch]) + choice
            - middle_count
    }

    fn sample_known_key_index(&mut self, initial_keys: u64, lower_bound: u64) -> u64 {
        let fixture_start = lower_bound.min(initial_keys);
        let fixture_keys = initial_keys - fixture_start;
        let successful_writes = self.successful_write_window(initial_keys, lower_bound);
        let successful_write_count = successful_writes
            .as_ref()
            .map_or(0, |window| self.successful_write_count(window));
        let candidates = fixture_keys.saturating_add(successful_write_count);
        if candidates == 0 {
            return 0;
        }

        let choice = self.rng.random_range(0..candidates);
        if choice < fixture_keys {
            return fixture_start + choice;
        }

        let write_number = self.successful_write_number_at(
            successful_writes
                .as_ref()
                .expect("write candidate requires an acknowledged write batch"),
            choice - fixture_keys,
        );
        self.prior_written_key_index(initial_keys, write_number)
            .expect("acknowledged write index should fit")
    }

    fn sample_latest_key_index(&mut self, initial_keys: u64) -> u64 {
        let lower_bound = if self.rng.random::<f64>() < self.spec.latest_prob {
            let latest_key = self
                .successful_write_window(initial_keys, 0)
                .and_then(|window| {
                    self.prior_written_key_index(initial_keys, window.last_write_number)
                })
                .unwrap_or_else(|| initial_keys.saturating_sub(1));
            latest_key.saturating_sub(self.spec.latest_window.get() - 1)
        } else {
            0
        };

        self.sample_known_key_index(initial_keys, lower_bound)
    }

    // Each arm draws the same amount of randomness on every call for a given
    // distribution; the stream is versioned by `WORKLOAD_GENERATOR_VERSION`.
    fn sample_key_index(&mut self, max_key_exclusive: u64) -> u64 {
        match self.spec.key_dist {
            KeyDistribution::Uniform => {
                if max_key_exclusive <= 1 {
                    return 0;
                }
                self.rng.random_range(0..max_key_exclusive)
            }
            KeyDistribution::Latest => self.sample_latest_key_index(max_key_exclusive),
            KeyDistribution::Zipfian => {
                let replace_sampler = self
                    .zipf_sampler
                    .as_ref()
                    .is_none_or(|sampler| sampler.max_key_exclusive != max_key_exclusive);
                if replace_sampler {
                    self.zipf_sampler = Some(Arc::new(ZipfSampler::new(
                        max_key_exclusive,
                        self.spec.zipf_theta,
                    )));
                }

                self.zipf_sampler
                    .as_ref()
                    .expect("zipf sampler is initialized")
                    .sample(&mut self.rng)
            }
        }
    }
}

impl ZipfSampler {
    pub(crate) fn new(max_key_exclusive: u64, theta: f64) -> Self {
        if max_key_exclusive <= 1 {
            return Self {
                max_key_exclusive,
                cdf: vec![1.0],
            };
        }

        let mut cdf = Vec::with_capacity(max_key_exclusive as usize);
        let mut normalization = 0.0;
        for rank in 1..=max_key_exclusive {
            normalization += (rank as f64).powf(-theta);
            cdf.push(normalization);
        }
        for probability in &mut cdf {
            *probability /= normalization;
        }
        *cdf.last_mut().expect("non-empty zipf CDF") = 1.0;

        Self {
            max_key_exclusive,
            cdf,
        }
    }

    fn sample(&self, rng: &mut rand::rngs::StdRng) -> u64 {
        let draw = rng.random();
        self.cdf.partition_point(|probability| *probability < draw) as u64
    }
}

/// Resolves scenario defaults and all-or-nothing custom ratio overrides.
pub fn resolve_mix(
    scenario: Scenario,
    read_ratio: Option<f64>,
    write_ratio: Option<f64>,
    scan_ratio: Option<f64>,
) -> anyhow::Result<WorkloadMix> {
    match (read_ratio, write_ratio, scan_ratio) {
        (None, None, None) => Ok(scenario.mix()),
        // Range and sum validation runs in `WorkloadSpec::validate` once the mix is built, so
        // only the all-or-nothing override shape is enforced here.
        (Some(read_ratio), Some(write_ratio), Some(scan_ratio)) => Ok(WorkloadMix {
            read_ratio,
            write_ratio,
            scan_ratio,
        }),
        _ => anyhow::bail!(
            "custom ratio override requires all of --read-ratio, --write-ratio, and --scan-ratio"
        ),
    }
}

/// Derives a stable RNG stream for a worker from the run seed.
pub fn worker_rng(base_seed: u64, worker_id: u64) -> rand::rngs::StdRng {
    let mixed = base_seed ^ worker_id.wrapping_mul(GOLDEN_RATIO_64);
    rand::rngs::StdRng::seed_from_u64(mixed)
}

/// Splits a total operation count across workers with deterministic remainder placement.
pub fn worker_operation_count(
    total_ops: u64,
    concurrency: NonZeroUsize,
    worker_id: usize,
) -> anyhow::Result<u64> {
    let range = worker_index_range(total_ops, concurrency, worker_id)?;
    Ok(range.end - range.start)
}

/// Splits a logical index range across workers with deterministic remainder placement.
pub fn worker_index_range(
    total_indices: u64,
    concurrency: NonZeroUsize,
    worker_id: usize,
) -> anyhow::Result<Range<u64>> {
    ensure!(
        worker_id < concurrency.get(),
        "worker_id must be less than concurrency"
    );

    let concurrency = concurrency.get() as u64;
    let base = total_indices / concurrency;
    let remainder = total_indices % concurrency;
    let worker_id = worker_id as u64;
    let start = worker_id * base + worker_id.min(remainder);
    let end = start + base + u64::from(worker_id < remainder);
    Ok(start..end)
}

/// Returns the concrete key index for one worker's deterministic write sequence.
pub fn worker_write_index(
    initial_keys: u64,
    concurrency: NonZeroUsize,
    worker_id: usize,
    write_number: u64,
) -> anyhow::Result<u64> {
    ensure!(
        worker_id < concurrency.get(),
        "worker_id must be less than concurrency"
    );

    let offset = write_number
        .checked_mul(concurrency.get() as u64)
        .and_then(|offset| offset.checked_add(worker_id as u64))
        .context("worker write index overflow")?;
    initial_keys
        .checked_add(offset)
        .context("worker write index overflow")
}

fn approx_eq(a: f64, b: f64, eps: f64) -> bool {
    (a - b).abs() <= eps
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{RngExt, SeedableRng};
    use std::collections::HashSet;

    fn nz(n: usize) -> NonZeroUsize {
        NonZeroUsize::new(n).unwrap()
    }

    fn sample_spec() -> WorkloadSpec {
        WorkloadSpec::new(
            WorkloadMix {
                read_ratio: 0.4,
                write_ratio: 0.1,
                scan_ratio: 0.5,
            },
            nz(25),
            KeyDistribution::Uniform,
            NonZeroU64::new(5_000).unwrap(),
            0.9,
            0.99,
        )
        .expect("sample workload spec should be valid")
    }

    fn worker_streams(
        seed: u64,
        spec: WorkloadSpec,
        total_ops: u64,
        concurrency: usize,
        write_batch_size: usize,
        max_key_exclusive: u64,
    ) -> Vec<Vec<Operation>> {
        (0..concurrency)
            .map(|worker| {
                let worker_ops =
                    worker_operation_count(total_ops, nz(concurrency), worker).unwrap();
                let mut plan = WorkerPlan::new(
                    seed,
                    worker as u64,
                    spec,
                    nz(concurrency),
                    nz(write_batch_size),
                );
                let mut write_batch = 0;
                (0..worker_ops)
                    .map(|_| {
                        let operation = plan.next_operation(max_key_exclusive);
                        if matches!(operation, Operation::Write) {
                            plan.record_write_result(write_batch, true).unwrap();
                            write_batch += 1;
                        }
                        operation
                    })
                    .collect()
            })
            .collect()
    }

    #[test]
    fn scenario_mixes_sum_to_one() {
        for scenario in [
            Scenario::ReadHeavy,
            Scenario::Balanced,
            Scenario::WriteHeavy,
            Scenario::ScanHeavy,
            Scenario::IngestBurst,
        ] {
            let mix = scenario.mix();
            assert!(approx_eq(
                mix.read_ratio + mix.write_ratio + mix.scan_ratio,
                1.0,
                1e-9
            ));
        }
    }

    #[test]
    fn resolve_mix_requires_all_custom_ratios() {
        let err = resolve_mix(Scenario::Balanced, Some(0.5), None, Some(0.5)).unwrap_err();
        assert!(err
            .to_string()
            .contains("requires all of --read-ratio, --write-ratio, and --scan-ratio"));
    }

    #[test]
    fn resolve_mix_custom_overrides_scenario() {
        let mix = resolve_mix(Scenario::ReadHeavy, Some(0.1), Some(0.2), Some(0.7))
            .expect("custom mix should parse");
        assert!(approx_eq(mix.read_ratio, 0.1, 1e-9));
        assert!(approx_eq(mix.write_ratio, 0.2, 1e-9));
        assert!(approx_eq(mix.scan_ratio, 0.7, 1e-9));
    }

    #[test]
    fn workload_spec_rejects_invalid_ratios() {
        let spec = WorkloadSpec {
            mix: WorkloadMix {
                read_ratio: 0.5,
                write_ratio: 0.5,
                scan_ratio: 0.5,
            },
            ..sample_spec()
        };
        assert!(spec.validate().is_err());
    }

    #[test]
    fn workload_spec_rejects_ratio_outside_unit_interval() {
        let spec = WorkloadSpec {
            mix: WorkloadMix {
                read_ratio: -0.1,
                write_ratio: 0.6,
                scan_ratio: 0.5,
            },
            ..sample_spec()
        };
        assert!(spec.validate().is_err());
    }

    #[test]
    fn latest_distribution_stays_in_window_when_prob_one() {
        let max = 10_000;
        let window = 100;
        let spec = WorkloadSpec {
            key_dist: KeyDistribution::Latest,
            latest_window: NonZeroU64::new(window).unwrap(),
            latest_prob: 1.0,
            ..sample_spec()
        };
        let mut plan = WorkerPlan::new(7, 0, spec, nz(1), nz(1));

        for _ in 0..1_000 {
            let idx = plan.sample_key_index(max);
            assert!(idx >= max - window);
            assert!(idx < max);
        }
    }

    #[test]
    fn all_distributions_respect_bounds() {
        for key_dist in [
            KeyDistribution::Uniform,
            KeyDistribution::Latest,
            KeyDistribution::Zipfian,
        ] {
            let spec = WorkloadSpec {
                key_dist,
                ..sample_spec()
            };
            let mut plan = WorkerPlan::new(11, 0, spec, nz(1), nz(1));

            for _ in 0..1_000 {
                let idx = plan.sample_key_index(500);
                assert!(idx < 500);
            }
        }
    }

    #[test]
    fn worker_rng_is_deterministic_per_seed_and_worker() {
        let mut a = worker_rng(42, 3);
        let mut b = worker_rng(42, 3);
        let seq_a: Vec<u64> = (0..8).map(|_| a.random()).collect();
        let seq_b: Vec<u64> = (0..8).map(|_| b.random()).collect();
        assert_eq!(seq_a, seq_b);
    }

    #[test]
    fn worker_rng_differs_across_workers() {
        let mut a = worker_rng(42, 3);
        let mut b = worker_rng(42, 4);
        let seq_a: Vec<u64> = (0..4).map(|_| a.random()).collect();
        let seq_b: Vec<u64> = (0..4).map(|_| b.random()).collect();
        assert_ne!(seq_a, seq_b);
    }

    #[test]
    fn zipfian_distribution_can_sample_the_last_key() {
        let spec = WorkloadSpec {
            key_dist: KeyDistribution::Zipfian,
            ..sample_spec()
        };
        let mut plan = WorkerPlan::new(11, 0, spec, nz(1), nz(1));

        assert!((0..10_000).any(|_| plan.sample_key_index(2) == 1));
    }

    #[test]
    fn zipfian_distribution_matches_theoretical_head_probability() {
        let theta = 0.99;
        let keys = 4u64;
        let samples = 100_000u64;
        let mut rng = rand::rngs::StdRng::seed_from_u64(7);
        let sampler = ZipfSampler::new(keys, theta);

        let mut counts = [0u64; 4];
        for _ in 0..samples {
            counts[sampler.sample(&mut rng) as usize] += 1;
        }

        for pair in counts.windows(2) {
            assert!(
                pair[0] > pair[1],
                "zipfian counts must decrease by rank: {counts:?}"
            );
        }

        let normalization: f64 = (1..=keys).map(|rank| (rank as f64).powf(-theta)).sum();
        let expected_head = 1.0 / normalization;
        let actual_head = counts[0] as f64 / samples as f64;
        assert!(
            (actual_head - expected_head).abs() < 0.02,
            "head key frequency {actual_head:.4} deviates from zipf pmf {expected_head:.4}"
        );
    }

    #[test]
    fn worker_plans_share_a_supplied_zipf_sampler() {
        let spec = WorkloadSpec {
            key_dist: KeyDistribution::Zipfian,
            ..sample_spec()
        };
        let sampler = Arc::new(ZipfSampler::new(100, spec.zipf_theta));
        let first = WorkerPlan::with_zipf_sampler(1, 0, spec, Some(sampler.clone()), nz(2), nz(1));
        let second = WorkerPlan::with_zipf_sampler(1, 1, spec, Some(sampler), nz(2), nz(1));

        assert!(Arc::ptr_eq(
            first.zipf_sampler.as_ref().expect("sampler is set"),
            second.zipf_sampler.as_ref().expect("sampler is set")
        ));
    }

    #[test]
    fn zipfian_distribution_keeps_full_support_near_parameter_bounds() {
        for theta in [0.000_001, 0.999_999] {
            let spec = WorkloadSpec {
                key_dist: KeyDistribution::Zipfian,
                zipf_theta: theta,
                ..sample_spec()
            };
            let mut plan = WorkerPlan::new(11, 0, spec, nz(1), nz(1));
            assert!(
                (0..10_000).any(|_| plan.sample_key_index(4) == 3),
                "last key was not sampled for theta={theta}"
            );
        }
    }

    #[test]
    fn worker_operation_count_distributes_remainder_to_first_workers() {
        let counts: Vec<u64> = (0..4)
            .map(|worker| worker_operation_count(10, nz(4), worker).unwrap())
            .collect();
        assert_eq!(counts, vec![3, 3, 2, 2]);
    }

    #[test]
    fn worker_index_ranges_balance_remainder() {
        let ranges: Vec<Range<u64>> = (0..4)
            .map(|worker| worker_index_range(7, nz(4), worker).unwrap())
            .collect();
        assert_eq!(ranges, vec![0..2, 2..4, 4..6, 6..7]);
    }

    #[test]
    fn worker_write_indexes_are_disjoint_and_replayable() {
        let indexes: Vec<u64> = (0..4)
            .flat_map(|worker| {
                (0..3).map(move |write_number| {
                    worker_write_index(100, nz(4), worker, write_number).unwrap()
                })
            })
            .collect();
        assert_eq!(
            indexes,
            vec![100, 104, 108, 101, 105, 109, 102, 106, 110, 103, 107, 111]
        );
    }

    #[test]
    fn worker_schedules_preserve_operation_streams_and_write_indexes() {
        fn run_schedule(schedule: &[usize], spec: WorkloadSpec) -> Vec<Vec<(Operation, u64)>> {
            let worker_count = 2;
            let write_batch_size = 3;
            let mut plans = [
                WorkerPlan::new(42, 0, spec, nz(worker_count), nz(write_batch_size)),
                WorkerPlan::new(42, 1, spec, nz(worker_count), nz(write_batch_size)),
            ];
            let mut writes = [0u64; 2];
            let mut operations = vec![Vec::new(), Vec::new()];

            for &worker in schedule {
                let operation = plans[worker].next_operation(100);
                let write_index = match operation {
                    Operation::Write => {
                        let write_batch = writes[worker];
                        let write_number = write_batch * write_batch_size as u64;
                        let index = worker_write_index(100, nz(worker_count), worker, write_number)
                            .unwrap();
                        plans[worker]
                            .record_write_result(write_batch, true)
                            .unwrap();
                        writes[worker] += 1;
                        index
                    }
                    _ => u64::MAX,
                };
                operations[worker].push((operation, write_index));
            }
            operations
        }

        let spec = WorkloadSpec::new(
            WorkloadMix {
                read_ratio: 0.5,
                write_ratio: 0.5,
                scan_ratio: 0.0,
            },
            nz(1),
            KeyDistribution::Latest,
            NonZeroU64::new(10).unwrap(),
            1.0,
            0.99,
        )
        .unwrap();
        let serial = (0..64)
            .map(|_| 0)
            .chain((0..64).map(|_| 1))
            .collect::<Vec<_>>();
        let interleaved = (0..64).flat_map(|_| [0, 1]).collect::<Vec<_>>();

        assert_eq!(
            run_schedule(&serial, spec),
            run_schedule(&interleaved, spec)
        );
    }

    #[test]
    fn worker_plan_is_replayable_for_same_seed_and_worker() {
        let spec = sample_spec();
        let mut a = WorkerPlan::new(42, 0, spec, nz(4), nz(100));
        let mut b = WorkerPlan::new(42, 0, spec, nz(4), nz(100));
        let ops_a: Vec<Operation> = (0..32).map(|_| a.next_operation(1_000)).collect();
        let ops_b: Vec<Operation> = (0..32).map(|_| b.next_operation(1_000)).collect();
        assert_eq!(ops_a, ops_b);
    }

    #[test]
    fn same_workload_config_and_seed_replays_logical_operations() {
        let spec = WorkloadSpec::new(
            resolve_mix(Scenario::ScanHeavy, None, None, None).unwrap(),
            nz(32),
            KeyDistribution::Latest,
            NonZeroU64::new(1_000).unwrap(),
            0.8,
            0.99,
        )
        .unwrap();
        let first = worker_streams(42, spec, 257, 8, 100, 10_000);
        let second = worker_streams(42, spec, 257, 8, 100, 10_000);
        let different_seed = worker_streams(43, spec, 257, 8, 100, 10_000);

        assert_eq!(first, second);
        assert_ne!(first, different_seed);
    }

    #[test]
    fn worker_plan_differs_across_workers() {
        let spec = sample_spec();
        let mut a = WorkerPlan::new(42, 0, spec, nz(4), nz(100));
        let mut b = WorkerPlan::new(42, 1, spec, nz(4), nz(100));
        let ops_a: Vec<Operation> = (0..32).map(|_| a.next_operation(1_000)).collect();
        let ops_b: Vec<Operation> = (0..32).map(|_| b.next_operation(1_000)).collect();
        assert_ne!(ops_a, ops_b);
    }

    #[test]
    fn latest_window_chases_prior_writes() {
        let spec = WorkloadSpec::new(
            WorkloadMix {
                read_ratio: 0.5,
                write_ratio: 0.5,
                scan_ratio: 0.0,
            },
            nz(25),
            KeyDistribution::Latest,
            NonZeroU64::new(10).unwrap(),
            1.0,
            0.99,
        )
        .expect("spec should validate");
        let initial = 1_000u64;
        let workers = 4usize;

        // Late reads must target prior appended keys instead of staying at the
        // static fixture boundary.
        let mut plan = WorkerPlan::with_zipf_sampler(7, 0, spec, None, nz(workers), nz(1));
        let mut read_indexes = Vec::new();
        let mut write_batch = 0;
        for _ in 0..2_000 {
            match plan.next_operation(initial) {
                Operation::Read { index } => read_indexes.push(index),
                Operation::Write => {
                    plan.record_write_result(write_batch, true).unwrap();
                    write_batch += 1;
                }
                Operation::Scan { .. } => unreachable!("scan ratio is zero"),
            }
        }
        let late_reads = &read_indexes[read_indexes.len() - 20..];
        assert!(
            late_reads.iter().all(|&idx| idx > initial),
            "late latest reads should chase appended keys, got {late_reads:?}"
        );

        // Identical execution shapes and seeds must remain replayable.
        let mut x = WorkerPlan::with_zipf_sampler(7, 0, spec, None, nz(workers), nz(1));
        let mut y = WorkerPlan::with_zipf_sampler(7, 0, spec, None, nz(workers), nz(1));
        let ops_x: Vec<Operation> = (0..256).map(|_| x.next_operation(initial)).collect();
        let ops_y: Vec<Operation> = (0..256).map(|_| y.next_operation(initial)).collect();
        assert_eq!(ops_x, ops_y);
    }

    #[test]
    fn latest_reads_target_keys_written_by_the_replayed_stream() {
        let spec = WorkloadSpec::new(
            WorkloadMix {
                read_ratio: 0.5,
                write_ratio: 0.5,
                scan_ratio: 0.0,
            },
            nz(25),
            KeyDistribution::Latest,
            NonZeroU64::new(10).unwrap(),
            1.0,
            0.99,
        )
        .expect("spec should validate");
        let initial = 1u64;
        let workers = 4usize;
        let batch_size = 3u64;
        let total_ops = 256u64;
        let mut read_count = 0;
        let mut appended_read_count = 0;

        for worker in 0..workers {
            let worker_ops = worker_operation_count(total_ops, nz(workers), worker)
                .expect("worker operation count should be valid");
            let mut plan = WorkerPlan::with_zipf_sampler(
                42,
                worker as u64,
                spec,
                None,
                nz(workers),
                nz(batch_size as usize),
            );
            let mut write_batch = 0u64;
            let mut written = HashSet::new();

            for _ in 0..worker_ops {
                match plan.next_operation(initial) {
                    Operation::Read { index } => {
                        read_count += 1;
                        if index >= initial {
                            appended_read_count += 1;
                            assert!(
                                written.contains(&index),
                                "latest read targeted key {index} before its write"
                            );
                        }
                    }
                    Operation::Write => {
                        for offset in 0..batch_size {
                            let write_number = write_batch * batch_size + offset;
                            let index =
                                worker_write_index(initial, nz(workers), worker, write_number)
                                    .expect("write index should be valid");
                            written.insert(index);
                        }
                        plan.record_write_result(write_batch, true).unwrap();
                        write_batch += 1;
                    }
                    Operation::Scan { .. } => unreachable!("scan ratio is zero"),
                }
            }
        }

        assert!(read_count > 0, "stream should contain reads");
        assert!(
            appended_read_count > 0,
            "stream should exercise reads from prior writes"
        );
    }

    #[test]
    fn latest_reads_do_not_target_failed_write_attempts() {
        let spec = WorkloadSpec::new(
            WorkloadMix {
                read_ratio: 0.5,
                write_ratio: 0.5,
                scan_ratio: 0.0,
            },
            nz(25),
            KeyDistribution::Latest,
            NonZeroU64::new(10).unwrap(),
            1.0,
            0.99,
        )
        .expect("spec should validate");
        let initial = 1u64;
        let mut plan = WorkerPlan::new(42, 0, spec, nz(1), nz(3));
        let mut failed_write_attempts = 0;

        for _ in 0..256 {
            match plan.next_operation(initial) {
                Operation::Read { index } => assert!(
                    index < initial,
                    "latest read targeted key {index} after {failed_write_attempts} failed write attempts"
                ),
                Operation::Write => failed_write_attempts += 1,
                Operation::Scan { .. } => unreachable!("scan ratio is zero"),
            }
        }

        assert!(failed_write_attempts > 0, "stream should contain writes");
    }

    #[test]
    fn latest_scans_do_not_target_failed_write_attempts() {
        let spec = WorkloadSpec::new(
            WorkloadMix {
                read_ratio: 0.0,
                write_ratio: 0.5,
                scan_ratio: 0.5,
            },
            nz(25),
            KeyDistribution::Latest,
            NonZeroU64::new(10).unwrap(),
            1.0,
            0.99,
        )
        .expect("spec should validate");
        let initial = 1u64;
        let mut plan = WorkerPlan::new(42, 0, spec, nz(1), nz(3));
        let mut failed_write_attempts = 0;

        for _ in 0..256 {
            match plan.next_operation(initial) {
                Operation::Read { .. } => unreachable!("read ratio is zero"),
                Operation::Scan { start, .. } => assert!(
                    start < initial,
                    "latest scan targeted key {start} after {failed_write_attempts} failed write attempts"
                ),
                Operation::Write => failed_write_attempts += 1,
            }
        }

        assert!(failed_write_attempts > 0, "stream should contain writes");
    }

    #[test]
    fn acknowledged_write_batches_keep_failed_gaps() {
        let spec = WorkloadSpec::new(
            WorkloadMix {
                read_ratio: 0.5,
                write_ratio: 0.5,
                scan_ratio: 0.0,
            },
            nz(25),
            KeyDistribution::Latest,
            NonZeroU64::new(10).unwrap(),
            1.0,
            0.99,
        )
        .expect("spec should validate");
        let mut plan = WorkerPlan::new(42, 0, spec, nz(1), nz(3));

        plan.record_write_result(0, true).unwrap();
        plan.record_write_result(1, false).unwrap();
        plan.record_write_result(2, true).unwrap();

        let window = plan
            .successful_write_window(1, 0)
            .expect("successful writes should be available");
        let writes: Vec<u64> = (0..plan.successful_write_count(&window))
            .map(|choice| plan.successful_write_number_at(&window, choice))
            .collect();

        assert_eq!(writes, [0, 1, 2, 6, 7, 8]);
    }
}
