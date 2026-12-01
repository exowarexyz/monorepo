//! Exoware benchmark workload runner.
//!
//! Usage:
//!   validation bench --store-url http://localhost:8080 --keys 10000 --ops 50000 \
//!     --batch-size 100 --scenario balanced
//!
//! Progress: `bench` emits `Benchmark progress` every `--progress-interval-secs` seconds. The
//! default is 10, and 0 disables it.

use crate::{
    client::{build_client, ClientArgs, ClientConfig},
    exec::{join_all_or_abort, spawn_progress_task, stop_progress_task},
    ingest::DEFAULT_INGEST_BATCH_SIZE,
    keyspace::{default_run_namespace, Keyspace, KeyspaceArgs, KEYSPACE_LAYOUT_VERSION},
    record::{record_refs, Record},
    report::{
        print_bench_report, read_bench_manifest_json, write_bench_report_json, BenchConfig,
        BenchManifest, BenchReport, LatencyHistogramsRecorder,
    },
    value::{value_for_index, DEFAULT_VALUE_SIZE, VALUE_GENERATOR_VERSION},
    workload::{
        resolve_mix, worker_operation_count, worker_write_index, KeyDistribution, Operation,
        Scenario, WorkerPlan, WorkloadSpec, ZipfSampler, DEFAULT_BENCH_SEED,
        WORKLOAD_GENERATOR_VERSION,
    },
};
use anyhow::{anyhow, ensure, Context};
use chrono::Utc;
use std::{
    num::{NonZeroU64, NonZeroUsize},
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::task::JoinSet;

/// Run an Exoware benchmark scenario workload.
#[derive(clap::Args, Debug)]
pub struct Args {
    /// Read benchmark config and seed from a manifest or previous JSON report.
    #[arg(
        long,
        conflicts_with_all = [
            "store_url",
            "keys",
            "ops",
            "batch_size",
            "concurrency",
            "scenario",
            "scan_length",
            "key_dist",
            "latest_window",
            "latest_prob",
            "zipf_theta",
            "read_ratio",
            "write_ratio",
            "scan_ratio",
            "seed",
            "read_retry_attempts",
            "request_compression",
            "key_len",
            "namespace",
            "value_size"
        ]
    )]
    manifest: Option<PathBuf>,
    #[command(flatten)]
    client: ClientArgs,
    /// Keys written by load before bench starts. Bench writes append after them.
    #[arg(long, default_value = "10000")]
    keys: NonZeroU64,
    /// Total number of benchmark operations across all workers.
    #[arg(long, default_value = "50000")]
    ops: NonZeroU64,
    /// Number of key/value pairs in each benchmark write operation.
    #[arg(long, default_value_t = DEFAULT_INGEST_BATCH_SIZE)]
    batch_size: NonZeroUsize,
    /// Number of concurrent benchmark workers.
    #[arg(long, default_value = "8")]
    concurrency: NonZeroUsize,
    /// Exoware scenario selector.
    #[arg(long, value_enum, default_value_t = Scenario::Balanced)]
    scenario: Scenario,
    /// Range query length for scan-heavy workloads.
    #[arg(long, default_value = "25")]
    scan_length: NonZeroUsize,
    /// Key distribution strategy for read/scan operations.
    #[arg(long, value_enum, default_value_t = KeyDistribution::Uniform)]
    key_dist: KeyDistribution,
    /// Size of "latest" key window for recency-tuned workloads.
    #[arg(long, default_value = "5000")]
    latest_window: NonZeroU64,
    /// Probability of sampling from latest window when key-dist=latest.
    #[arg(long, default_value_t = 0.90)]
    latest_prob: f64,
    /// Zipfian skew parameter when key-dist=zipfian (must be in (0, 1)).
    #[arg(long, default_value_t = 0.99)]
    zipf_theta: f64,
    /// Optional custom read ratio override (must be used with write+scan).
    #[arg(long)]
    read_ratio: Option<f64>,
    /// Optional custom write ratio override (must be used with read+scan).
    #[arg(long)]
    write_ratio: Option<f64>,
    /// Optional custom scan ratio override (must be used with read+write).
    #[arg(long)]
    scan_ratio: Option<f64>,
    /// Deterministic RNG seed used for benchmark operation selection.
    #[arg(long, default_value_t = DEFAULT_BENCH_SEED)]
    seed: u64,
    #[command(flatten)]
    keyspace: KeyspaceArgs,
    /// Size in bytes of generated values written by ingest operations.
    #[arg(long, default_value_t = DEFAULT_VALUE_SIZE)]
    value_size: usize,
    /// Emit periodic `Benchmark progress` logs every N seconds (0 = off).
    #[arg(long, default_value_t = 10)]
    progress_interval_secs: u64,
    /// Write a JSON benchmark report to this path.
    #[arg(long)]
    output: Option<PathBuf>,
}

/// Validated benchmark configuration used by the executor.
#[derive(Debug)]
pub struct Config {
    client: ClientConfig,
    namespace: u64,
    keyspace: Keyspace,
    initial_keys: NonZeroU64,
    value_size: usize,
    batch_size: NonZeroUsize,
    total_ops: NonZeroU64,
    concurrency: NonZeroUsize,
    scenario: Scenario,
    workload: WorkloadSpec,
    seed: u64,
    progress_interval_secs: u64,
    output: Option<PathBuf>,
}

impl TryFrom<Args> for Config {
    type Error = anyhow::Error;

    fn try_from(args: Args) -> anyhow::Result<Self> {
        if let Some(path) = args.manifest {
            return Self::try_from_manifest(
                read_bench_manifest_json(&path)?,
                args.client.request_timeout(),
                args.output,
                args.progress_interval_secs,
            );
        }

        let mix = resolve_mix(
            args.scenario,
            args.read_ratio,
            args.write_ratio,
            args.scan_ratio,
        )?;
        let namespace = args
            .keyspace
            .namespace
            .unwrap_or_else(|| default_run_namespace(0));
        let workload = WorkloadSpec::new(
            mix,
            args.scan_length,
            args.key_dist,
            args.latest_window,
            args.latest_prob,
            args.zipf_theta,
        )?;

        Ok(Self {
            client: args.client.into_config()?,
            namespace,
            keyspace: Keyspace::from_u64_namespace(namespace, args.keyspace.key_len)?,
            initial_keys: args.keys,
            value_size: args.value_size,
            batch_size: args.batch_size,
            total_ops: args.ops,
            concurrency: args.concurrency,
            scenario: args.scenario,
            workload,
            seed: args.seed,
            progress_interval_secs: args.progress_interval_secs,
            output: args.output,
        })
    }
}

impl Config {
    // A manifest fixes the workload. The request timeout only decides when a stalled request
    // counts as an error, so it stays a flag of the run.
    fn try_from_manifest(
        manifest: BenchManifest,
        request_timeout: Duration,
        output: Option<PathBuf>,
        progress_interval_secs: u64,
    ) -> anyhow::Result<Self> {
        ensure!(
            manifest.config.keyspace_layout_version == KEYSPACE_LAYOUT_VERSION,
            "manifest keyspace_layout_version {} does not match current version {}",
            manifest.config.keyspace_layout_version,
            KEYSPACE_LAYOUT_VERSION
        );
        ensure!(
            manifest.config.value_generator_version == VALUE_GENERATOR_VERSION,
            "manifest value_generator_version {} does not match current version {}",
            manifest.config.value_generator_version,
            VALUE_GENERATOR_VERSION
        );
        ensure!(
            manifest.config.workload_generator_version == WORKLOAD_GENERATOR_VERSION,
            "manifest workload_generator_version {} does not match current version {}",
            manifest.config.workload_generator_version,
            WORKLOAD_GENERATOR_VERSION
        );
        let request_compression = manifest
            .config
            .request_compression
            .context("current manifest requires request_compression")?;
        let initial_keys = NonZeroU64::new(manifest.config.initial_keys)
            .context("manifest initial_keys must be > 0")?;
        let concurrency = NonZeroUsize::new(manifest.config.concurrency)
            .context("manifest concurrency must be > 0")?;
        let batch_size = NonZeroUsize::new(manifest.config.batch_size)
            .context("manifest batch_size must be > 0")?;
        let total_ops =
            NonZeroU64::new(manifest.config.total_ops).context("manifest total_ops must be > 0")?;
        let read_retry_attempts = NonZeroUsize::new(manifest.config.read_retry_attempts)
            .context("manifest read_retry_attempts must be > 0")?;
        manifest.config.workload.validate()?;

        Ok(Self {
            client: ClientConfig::new(manifest.config.store_url, read_retry_attempts)?
                .with_request_compression(request_compression)
                .with_request_timeout(request_timeout)?,
            namespace: manifest.config.namespace,
            keyspace: Keyspace::from_u64_namespace(
                manifest.config.namespace,
                manifest.config.key_len,
            )?,
            initial_keys,
            value_size: manifest.config.value_size,
            batch_size,
            total_ops,
            concurrency,
            scenario: manifest.config.scenario,
            workload: manifest.config.workload,
            seed: manifest.seed,
            progress_interval_secs,
            output,
        })
    }
}

pub async fn run(args: Args) -> anyhow::Result<()> {
    run_workload(Config::try_from(args)?).await?;
    Ok(())
}

async fn run_workload(config: Config) -> anyhow::Result<BenchReport> {
    let Config {
        client: client_config,
        namespace,
        keyspace,
        initial_keys,
        value_size,
        batch_size,
        total_ops,
        concurrency,
        scenario,
        workload,
        seed,
        progress_interval_secs,
        output,
    } = config;
    let initial_keys = initial_keys.get();
    let total_ops = total_ops.get();

    let client = Arc::new(build_client(&client_config)?);
    let report_config = BenchConfig {
        store_url: client_config.store_url().to_owned(),
        namespace,
        initial_keys,
        total_ops,
        concurrency: concurrency.get(),
        scenario,
        workload,
        key_len: keyspace.key_len(),
        value_size,
        batch_size: batch_size.get(),
        keyspace_layout_version: KEYSPACE_LAYOUT_VERSION,
        value_generator_version: VALUE_GENERATOR_VERSION,
        workload_generator_version: WORKLOAD_GENERATOR_VERSION,
        read_retry_attempts: client_config.read_retry_attempts().get(),
        request_compression: Some(client_config.request_compression()),
    };
    // Shared so the progress task can read them. Everything else a worker counts
    // stays in its own `WorkerTally` until it finishes.
    let ops_done = Arc::new(AtomicU64::new(0));
    let errors = Arc::new(AtomicU64::new(0));

    // Uniform and Zipfian reads sample the prepared fixture. Latest reads also
    // sample prior writes from the current worker's deterministic lane.
    let readable_key_count = initial_keys;
    let zipf_sampler = (workload.key_dist == KeyDistribution::Zipfian)
        .then(|| Arc::new(ZipfSampler::new(readable_key_count, workload.zipf_theta)));
    let started_at = Utc::now();
    let start = Instant::now();

    tracing::info!(
        initial_keys,
        total_ops,
        concurrency,
        namespace,
        scenario = ?scenario,
        read_ratio = workload.mix.read_ratio,
        write_ratio = workload.mix.write_ratio,
        scan_ratio = workload.mix.scan_ratio,
        scan_length = workload.scan_length,
        batch_size,
        key_dist = ?workload.key_dist,
        latest_window = workload.latest_window,
        latest_prob = workload.latest_prob,
        zipf_theta = workload.zipf_theta,
        seed,
        progress_interval_secs,
        "Starting benchmark phase"
    );

    let mut workers = JoinSet::new();

    for worker in 0..concurrency.get() {
        let client = client.clone();
        let keyspace = keyspace.clone();
        let ops_done = ops_done.clone();
        let errors = errors.clone();
        let zipf_sampler = zipf_sampler.clone();
        let worker_ops = worker_operation_count(total_ops, concurrency, worker)?;
        let worker_workload = workload;

        workers.spawn(async move {
            let mut plan = WorkerPlan::with_zipf_sampler(
                seed,
                worker as u64,
                worker_workload,
                zipf_sampler,
                concurrency,
                batch_size,
            );
            let mut write_number = 0u64;
            let mut tally = WorkerTally::default();

            for _ in 0..worker_ops {
                match plan.next_operation(readable_key_count) {
                    Operation::Read { index } => {
                        let key = keyspace.inserted_key(index);
                        let request_start = Instant::now();
                        let result = client.query().get(&key).await;
                        tally.latencies.record_read(request_start.elapsed());
                        match result {
                            Ok(Some(_)) => tally.reads_ok += 1,
                            Ok(None) => tally.reads_miss += 1,
                            Err(e) => {
                                tracing::debug!("Lookup error: {e}");
                                errors.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                    Operation::Scan { start, limit } => {
                        let start_key = keyspace.inserted_key(start);
                        let end_key = keyspace.scan_upper_bound(&start_key);
                        let request_start = Instant::now();
                        let result = client.query().range(&start_key, &end_key, limit).await;
                        tally.latencies.record_scan(request_start.elapsed());
                        match result {
                            Ok(rows) => {
                                tally.scans_ok += 1;
                                tally.scans_rows += rows.len() as u64;
                            }
                            Err(e) => {
                                tracing::debug!("Range error: {e}");
                                errors.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                    Operation::Write => {
                        let batch_number = write_number;
                        let mut records = Vec::with_capacity(batch_size.get());
                        for batch_offset in 0..batch_size.get() {
                            let write_idx = worker_batch_write_index(
                                initial_keys,
                                concurrency,
                                worker,
                                batch_number,
                                batch_offset,
                                batch_size.get(),
                            )?;
                            records.push(Record {
                                key: keyspace.inserted_key(write_idx),
                                value: value_for_index(namespace, write_idx, value_size),
                            });
                        }
                        write_number += 1;
                        let refs = record_refs(&records);

                        let request_start = Instant::now();
                        let result = client.ingest().put_many(&refs).await;
                        tally.latencies.record_write(request_start.elapsed());
                        plan.record_write_result(batch_number, result.is_ok())?;
                        match result {
                            Ok(_) => tally.writes_ok += 1,
                            Err(e) => {
                                tracing::debug!("Ingest error: {e}");
                                errors.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                }

                ops_done.fetch_add(1, Ordering::Relaxed);
            }
            Ok::<_, anyhow::Error>(tally)
        });
    }

    let progress_task = spawn_progress_task(
        ops_done.clone(),
        total_ops,
        progress_interval_secs,
        start,
        {
            let errors = errors.clone();
            move |progress| {
                tracing::info!(
                    ops_done = progress.done,
                    total_ops,
                    errors = errors.load(Ordering::Relaxed),
                    elapsed_secs = %format!("{:.1}", progress.elapsed_secs),
                    current_ops_per_sec = progress.per_sec as u64,
                    percent_complete = %format!("{:.1}", progress.percent),
                    "Benchmark progress"
                );
            }
        },
    );

    let mut totals = WorkerTally::default();
    let workers_result = join_all_or_abort(&mut workers, "benchmark worker", |tally| {
        totals.merge(&tally);
    })
    .await;

    stop_progress_task(progress_task).await;
    workers_result?;

    let elapsed = start.elapsed();
    let finished_at = Utc::now();
    let total = ops_done.load(Ordering::Relaxed);
    let report = BenchReport {
        config: report_config,
        seed,
        elapsed_ms: u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
        operations: total,
        reads: totals.reads_ok + totals.reads_miss,
        writes: totals.writes_ok,
        errors: errors.load(Ordering::Relaxed),
        scans: totals.scans_ok,
        scan_rows: totals.scans_rows,
        read_misses: totals.reads_miss,
        latency_histograms: totals.latencies.snapshot(),
    };
    print_bench_report(&report);
    if report.read_misses > 0 {
        match report.config.workload.key_dist {
            KeyDistribution::Latest => tracing::warn!(
                read_misses = report.read_misses,
                reads = report.reads,
                "benchmark observed missing latest reads. Inspect post-write visibility before using these results"
            ),
            KeyDistribution::Uniform | KeyDistribution::Zipfian => tracing::warn!(
                read_misses = report.read_misses,
                reads = report.reads,
                "benchmark observed missing fixture reads. Verify the intended fixture before using these results"
            ),
        }
    }
    if let Some(path) = output {
        write_bench_report_json(&path, &report, started_at, finished_at)?;
    }

    Ok(report)
}

/// What one benchmark worker observed. Latency is recorded for every SDK
/// attempt, including failed backend calls, so error-heavy runs still explain
/// where time was spent.
#[derive(Default)]
struct WorkerTally {
    reads_ok: u64,
    reads_miss: u64,
    writes_ok: u64,
    scans_ok: u64,
    scans_rows: u64,
    latencies: LatencyHistogramsRecorder,
}

impl WorkerTally {
    fn merge(&mut self, other: &Self) {
        self.reads_ok += other.reads_ok;
        self.reads_miss += other.reads_miss;
        self.writes_ok += other.writes_ok;
        self.scans_ok += other.scans_ok;
        self.scans_rows += other.scans_rows;
        self.latencies.merge(&other.latencies);
    }
}

fn worker_batch_write_index(
    initial_keys: u64,
    concurrency: NonZeroUsize,
    worker: usize,
    batch_number: u64,
    batch_offset: usize,
    batch_size: usize,
) -> anyhow::Result<u64> {
    let batch_size = u64::try_from(batch_size).map_err(|_| anyhow!("batch size exceeds u64"))?;
    let batch_offset =
        u64::try_from(batch_offset).map_err(|_| anyhow!("batch offset exceeds u64"))?;
    let write_number = batch_number
        .checked_mul(batch_size)
        .and_then(|number| number.checked_add(batch_offset))
        .context("worker batch write index overflow")?;
    worker_write_index(initial_keys, concurrency, worker, write_number)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{client::RequestCompression, keyspace::DEFAULT_KEY_LEN};
    use axum::{
        serve::{Listener, ListenerExt},
        Router,
    };
    use clap::Parser;
    use connectrpc::{Chain, ConnectError, ConnectRpcService, RequestContext, ServiceRequest};
    use exoware_sdk::{
        common::kv::v1::Entry,
        ingest::{
            PutRequest, PutResponse, Service as IngestService, ServiceServer as IngestServiceServer,
        },
        query::{
            GetManyFrame, GetManyRequest, GetRequest, GetResponse, RangeFrame, RangeManyFrame,
            RangeManyRequest, RangeRequest, ReduceManyFrame, ReduceManyRequest, ReduceRequest,
            ReduceResponse, Service as QueryService, ServiceServer as QueryServiceServer,
        },
        transport::set_tcp_nodelay,
    };
    use futures::{stream, StreamExt};
    use std::{
        collections::HashSet,
        sync::{Arc, Mutex},
    };

    const TEST_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

    #[derive(Parser)]
    struct BenchCli {
        #[command(flatten)]
        args: Args,
    }

    #[derive(Clone)]
    struct BenchIngestHarness {
        batch_sizes: Arc<Mutex<Vec<usize>>>,
    }

    #[derive(Clone, Debug, Eq, PartialEq)]
    struct CapturedRange {
        start: Vec<u8>,
        end: Vec<u8>,
        limit: Option<u32>,
    }

    #[derive(Clone)]
    struct BenchQueryHarness {
        ranges: Arc<Mutex<Vec<CapturedRange>>>,
    }

    #[derive(Default)]
    struct BenchStoreState {
        available_keys: HashSet<Vec<u8>>,
        written_keys: HashSet<Vec<u8>>,
        written_read_hits: usize,
        reject_writes: bool,
    }

    #[derive(Clone)]
    struct BenchStoreHarness {
        state: Arc<Mutex<BenchStoreState>>,
    }

    #[allow(refining_impl_trait)]
    impl IngestService for BenchIngestHarness {
        async fn put(
            &self,
            _ctx: RequestContext,
            request: ServiceRequest<'_, PutRequest>,
        ) -> connectrpc::ServiceResult<PutResponse> {
            self.batch_sizes
                .lock()
                .expect("batch size lock")
                .push(request.kvs.len());
            connectrpc::Response::ok(PutResponse {
                sequence_number: 1,
                ..Default::default()
            })
        }
    }

    #[allow(refining_impl_trait)]
    impl QueryService for BenchQueryHarness {
        async fn get(
            &self,
            _ctx: RequestContext,
            _request: ServiceRequest<'_, GetRequest>,
        ) -> connectrpc::ServiceResult<GetResponse> {
            Err(ConnectError::unimplemented("test harness"))
        }

        async fn get_many(
            &self,
            _ctx: RequestContext,
            _request: ServiceRequest<'_, GetManyRequest>,
        ) -> connectrpc::ServiceResult<connectrpc::ServiceStream<GetManyFrame>> {
            Err(ConnectError::unimplemented("test harness"))
        }

        async fn range(
            &self,
            _ctx: RequestContext,
            request: ServiceRequest<'_, RangeRequest>,
        ) -> connectrpc::ServiceResult<connectrpc::ServiceStream<RangeFrame>> {
            self.ranges
                .lock()
                .expect("range request lock")
                .push(CapturedRange {
                    start: request.start.to_vec(),
                    end: request.end.to_vec(),
                    limit: request.limit,
                });
            let entry = Entry {
                key: request.start.to_vec().into(),
                value: vec![1].into(),
                ..Default::default()
            };
            Ok(connectrpc::Response::stream(stream::iter([Ok(
                RangeFrame {
                    results: vec![entry.clone(), entry],
                    ..Default::default()
                },
            )])))
        }

        async fn reduce(
            &self,
            _ctx: RequestContext,
            _request: ServiceRequest<'_, ReduceRequest>,
        ) -> connectrpc::ServiceResult<connectrpc::ServiceStream<ReduceResponse>> {
            Err(ConnectError::unimplemented("test harness"))
        }

        async fn range_many(
            &self,
            _ctx: RequestContext,
            _request: ServiceRequest<'_, RangeManyRequest>,
        ) -> connectrpc::ServiceResult<connectrpc::ServiceStream<RangeManyFrame>> {
            Err(ConnectError::unimplemented("test harness"))
        }

        async fn reduce_many(
            &self,
            _ctx: RequestContext,
            _request: ServiceRequest<'_, ReduceManyRequest>,
        ) -> connectrpc::ServiceResult<connectrpc::ServiceStream<ReduceManyFrame>> {
            Err(ConnectError::unimplemented("test harness"))
        }
    }

    #[allow(refining_impl_trait)]
    impl IngestService for BenchStoreHarness {
        async fn put(
            &self,
            _ctx: RequestContext,
            request: ServiceRequest<'_, PutRequest>,
        ) -> connectrpc::ServiceResult<PutResponse> {
            let mut state = self.state.lock().expect("store state lock");
            if state.reject_writes {
                return Err(ConnectError::invalid_argument("put rejected"));
            }
            for entry in request.kvs.iter() {
                let key = entry.key.to_vec();
                state.available_keys.insert(key.clone());
                state.written_keys.insert(key);
            }
            connectrpc::Response::ok(PutResponse {
                sequence_number: 1,
                ..Default::default()
            })
        }
    }

    #[allow(refining_impl_trait)]
    impl QueryService for BenchStoreHarness {
        async fn get(
            &self,
            _ctx: RequestContext,
            request: ServiceRequest<'_, GetRequest>,
        ) -> connectrpc::ServiceResult<GetResponse> {
            let mut state = self.state.lock().expect("store state lock");
            let value = state
                .available_keys
                .contains(request.key)
                .then(|| vec![1].into());
            if state.written_keys.contains(request.key) {
                state.written_read_hits += 1;
            }
            connectrpc::Response::ok(GetResponse {
                value,
                ..Default::default()
            })
        }

        async fn get_many(
            &self,
            _ctx: RequestContext,
            _request: ServiceRequest<'_, GetManyRequest>,
        ) -> connectrpc::ServiceResult<connectrpc::ServiceStream<GetManyFrame>> {
            Err(ConnectError::unimplemented("test harness"))
        }

        async fn range(
            &self,
            _ctx: RequestContext,
            _request: ServiceRequest<'_, RangeRequest>,
        ) -> connectrpc::ServiceResult<connectrpc::ServiceStream<RangeFrame>> {
            Err(ConnectError::unimplemented("test harness"))
        }

        async fn reduce(
            &self,
            _ctx: RequestContext,
            _request: ServiceRequest<'_, ReduceRequest>,
        ) -> connectrpc::ServiceResult<connectrpc::ServiceStream<ReduceResponse>> {
            Err(ConnectError::unimplemented("test harness"))
        }

        async fn range_many(
            &self,
            _ctx: RequestContext,
            _request: ServiceRequest<'_, RangeManyRequest>,
        ) -> connectrpc::ServiceResult<connectrpc::ServiceStream<RangeManyFrame>> {
            Err(ConnectError::unimplemented("test harness"))
        }

        async fn reduce_many(
            &self,
            _ctx: RequestContext,
            _request: ServiceRequest<'_, ReduceManyRequest>,
        ) -> connectrpc::ServiceResult<connectrpc::ServiceStream<ReduceManyFrame>> {
            Err(ConnectError::unimplemented("test harness"))
        }
    }

    // Accepts every query and never completes one, as a store looks from behind a connection
    // that died without a reset.
    #[derive(Clone)]
    struct StalledQueryHarness;

    #[allow(refining_impl_trait)]
    impl QueryService for StalledQueryHarness {
        async fn get(
            &self,
            _ctx: RequestContext,
            _request: ServiceRequest<'_, GetRequest>,
        ) -> connectrpc::ServiceResult<GetResponse> {
            std::future::pending().await
        }

        async fn get_many(
            &self,
            _ctx: RequestContext,
            _request: ServiceRequest<'_, GetManyRequest>,
        ) -> connectrpc::ServiceResult<connectrpc::ServiceStream<GetManyFrame>> {
            Err(ConnectError::unimplemented("test harness"))
        }

        // The first frame arrives, so only the wait for the next one can time out.
        async fn range(
            &self,
            _ctx: RequestContext,
            request: ServiceRequest<'_, RangeRequest>,
        ) -> connectrpc::ServiceResult<connectrpc::ServiceStream<RangeFrame>> {
            let first = RangeFrame {
                results: vec![Entry {
                    key: request.start.to_vec().into(),
                    value: vec![1].into(),
                    ..Default::default()
                }],
                ..Default::default()
            };
            Ok(connectrpc::Response::stream(
                stream::iter([Ok(first)]).chain(stream::pending()),
            ))
        }

        async fn reduce(
            &self,
            _ctx: RequestContext,
            _request: ServiceRequest<'_, ReduceRequest>,
        ) -> connectrpc::ServiceResult<connectrpc::ServiceStream<ReduceResponse>> {
            Err(ConnectError::unimplemented("test harness"))
        }

        async fn range_many(
            &self,
            _ctx: RequestContext,
            _request: ServiceRequest<'_, RangeManyRequest>,
        ) -> connectrpc::ServiceResult<connectrpc::ServiceStream<RangeManyFrame>> {
            Err(ConnectError::unimplemented("test harness"))
        }

        async fn reduce_many(
            &self,
            _ctx: RequestContext,
            _request: ServiceRequest<'_, ReduceManyRequest>,
        ) -> connectrpc::ServiceResult<connectrpc::ServiceStream<ReduceManyFrame>> {
            Err(ConnectError::unimplemented("test harness"))
        }
    }

    async fn spawn_stalled_query_harness() -> String {
        let connect = ConnectRpcService::new(QueryServiceServer::new(StalledQueryHarness));
        let app = Router::new().fallback_service(connect);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test listener")
            .tap_io(set_tcp_nodelay);
        let url = format!(
            "http://{}",
            listener.local_addr().expect("listener address")
        );
        tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve test app");
        });
        url
    }

    async fn spawn_ingest_harness() -> (String, Arc<Mutex<Vec<usize>>>) {
        let batch_sizes = Arc::new(Mutex::new(Vec::new()));
        let harness = BenchIngestHarness {
            batch_sizes: batch_sizes.clone(),
        };
        let connect = ConnectRpcService::new(IngestServiceServer::new(harness));
        let app = Router::new().fallback_service(connect);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test listener")
            .tap_io(set_tcp_nodelay);
        let url = format!(
            "http://{}",
            listener.local_addr().expect("listener address")
        );
        tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve test app");
        });
        (url, batch_sizes)
    }

    async fn spawn_query_harness() -> (String, Arc<Mutex<Vec<CapturedRange>>>) {
        let ranges = Arc::new(Mutex::new(Vec::new()));
        let harness = BenchQueryHarness {
            ranges: ranges.clone(),
        };
        let connect = ConnectRpcService::new(QueryServiceServer::new(harness));
        let app = Router::new().fallback_service(connect);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test listener")
            .tap_io(set_tcp_nodelay);
        let url = format!(
            "http://{}",
            listener.local_addr().expect("listener address")
        );
        tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve test app");
        });
        (url, ranges)
    }

    async fn spawn_store_harness() -> (String, Arc<Mutex<BenchStoreState>>) {
        let state = Arc::new(Mutex::new(BenchStoreState::default()));
        let harness = BenchStoreHarness {
            state: state.clone(),
        };
        let connect = ConnectRpcService::new(Chain(
            IngestServiceServer::new(harness.clone()),
            QueryServiceServer::new(harness),
        ));
        let app = Router::new().fallback_service(connect);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test listener")
            .tap_io(set_tcp_nodelay);
        let url = format!(
            "http://{}",
            listener.local_addr().expect("listener address")
        );
        tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve test app");
        });
        (url, state)
    }

    fn sample_manifest() -> BenchManifest {
        BenchManifest::new(
            BenchConfig {
                store_url: "http://localhost:8080/".to_string(),
                initial_keys: 1_000,
                namespace: 42,
                total_ops: 10_000,
                concurrency: 4,
                scenario: Scenario::ScanHeavy,
                workload: WorkloadSpec::new(
                    crate::workload::WorkloadMix {
                        read_ratio: 0.4,
                        write_ratio: 0.1,
                        scan_ratio: 0.5,
                    },
                    NonZeroUsize::new(25).unwrap(),
                    KeyDistribution::Latest,
                    NonZeroU64::new(500).unwrap(),
                    0.8,
                    0.99,
                )
                .unwrap(),
                key_len: DEFAULT_KEY_LEN,
                value_size: DEFAULT_VALUE_SIZE,
                batch_size: DEFAULT_INGEST_BATCH_SIZE.get(),
                keyspace_layout_version: KEYSPACE_LAYOUT_VERSION,
                value_generator_version: VALUE_GENERATOR_VERSION,
                workload_generator_version: WORKLOAD_GENERATOR_VERSION,
                read_retry_attempts: 5,
                request_compression: Some(RequestCompression::None),
            },
            123,
        )
    }

    fn sample_args() -> Args {
        Args {
            client: ClientArgs {
                store_url: "http://localhost:8080/".to_string(),
                read_retry_attempts: NonZeroUsize::new(3).unwrap(),
                request_compression: RequestCompression::default(),
                request_timeout_ms: 30_000,
            },
            manifest: None,
            keys: NonZeroU64::new(10_000).unwrap(),
            ops: NonZeroU64::new(50_000).unwrap(),
            batch_size: DEFAULT_INGEST_BATCH_SIZE,
            concurrency: NonZeroUsize::new(8).unwrap(),
            scenario: Scenario::Balanced,
            scan_length: NonZeroUsize::new(25).unwrap(),
            key_dist: KeyDistribution::Uniform,
            latest_window: NonZeroU64::new(5_000).unwrap(),
            latest_prob: 0.90,
            zipf_theta: 0.99,
            read_ratio: None,
            write_ratio: None,
            scan_ratio: None,
            seed: DEFAULT_BENCH_SEED,
            keyspace: KeyspaceArgs {
                key_len: DEFAULT_KEY_LEN,
                namespace: Some(42),
            },
            value_size: DEFAULT_VALUE_SIZE,
            progress_interval_secs: 10,
            output: None,
        }
    }

    #[test]
    fn config_normalizes_url() {
        let config = Config::try_from(sample_args()).expect("bench args should be valid");
        assert_eq!(config.client.store_url(), "http://localhost:8080");
    }

    #[test]
    fn manifest_rejects_request_compression_override() {
        assert!(BenchCli::try_parse_from([
            "validation",
            "--manifest",
            "report.json",
            "--request-compression",
            "none",
        ])
        .is_err());

        let parsed = BenchCli::try_parse_from(["validation", "--manifest", "report.json"])
            .expect("manifest without overrides should parse");
        assert_eq!(parsed.args.manifest, Some(PathBuf::from("report.json")));
    }

    #[test]
    fn manifest_accepts_a_request_timeout() {
        let parsed = BenchCli::try_parse_from([
            "validation",
            "--manifest",
            "report.json",
            "--request-timeout-ms",
            "250",
        ])
        .expect("the request timeout is not part of a manifest");
        assert_eq!(
            parsed.args.client.request_timeout(),
            Duration::from_millis(250)
        );
    }

    #[test]
    fn config_uses_key_len() {
        let mut args = sample_args();
        args.keyspace.key_len = 24;
        let config = Config::try_from(args).expect("bench args should be valid");
        assert_eq!(config.keyspace.key_len(), 24);
    }

    #[test]
    fn config_uses_namespace() {
        let config = Config::try_from(sample_args()).expect("bench args should be valid");
        assert_eq!(config.namespace, 42);
        assert_eq!(
            config.keyspace.inserted_key(0),
            Keyspace::from_u64_namespace(42, DEFAULT_KEY_LEN)
                .unwrap()
                .inserted_key(0)
        );
    }

    #[test]
    fn config_resolves_custom_mix() {
        let mut args = sample_args();
        args.read_ratio = Some(0.1);
        args.write_ratio = Some(0.2);
        args.scan_ratio = Some(0.7);

        let config = Config::try_from(args).expect("custom mix should parse");
        assert_eq!(config.workload.mix.read_ratio, 0.1);
        assert_eq!(config.workload.mix.write_ratio, 0.2);
        assert_eq!(config.workload.mix.scan_ratio, 0.7);
    }

    #[test]
    fn batch_write_indexes_are_disjoint_across_workers_and_batches() {
        let mut indexes = HashSet::new();
        for worker in 0..4 {
            for batch_number in 0..3 {
                for batch_offset in 0..DEFAULT_INGEST_BATCH_SIZE.get() {
                    let index = worker_batch_write_index(
                        10_000,
                        NonZeroUsize::new(4).unwrap(),
                        worker,
                        batch_number,
                        batch_offset,
                        DEFAULT_INGEST_BATCH_SIZE.get(),
                    )
                    .expect("batch index should be representable");
                    assert!(indexes.insert(index), "duplicate batch write index {index}");
                }
            }
        }
        assert_eq!(indexes.len(), 4 * 3 * DEFAULT_INGEST_BATCH_SIZE.get());
    }

    #[tokio::test]
    async fn write_operations_send_configured_ingest_batches() {
        let (url, batch_sizes) = spawn_ingest_harness().await;
        let mut args = sample_args();
        args.client.store_url = url;
        args.keys = NonZeroU64::new(1).unwrap();
        args.ops = NonZeroU64::new(4).unwrap();
        args.batch_size = NonZeroUsize::new(3).unwrap();
        args.concurrency = NonZeroUsize::new(1).unwrap();
        args.read_ratio = Some(0.0);
        args.write_ratio = Some(1.0);
        args.scan_ratio = Some(0.0);
        args.progress_interval_secs = 0;

        run(args)
            .await
            .expect("write-only benchmark should succeed");
        assert_eq!(
            batch_sizes.lock().expect("batch size lock").as_slice(),
            [3, 3, 3, 3]
        );
    }

    #[tokio::test]
    async fn latest_reads_hit_keys_appended_by_earlier_puts() {
        let initial_keys = 1u64;
        let batch_size = 3usize;
        let seed = 42u64;
        let mix = crate::workload::WorkloadMix {
            read_ratio: 0.5,
            write_ratio: 0.5,
            scan_ratio: 0.0,
        };
        let workload = WorkloadSpec::new(
            mix,
            NonZeroUsize::MIN,
            KeyDistribution::Latest,
            NonZeroU64::new(10).unwrap(),
            1.0,
            0.99,
        )
        .expect("latest workload should validate");
        let mut replay = WorkerPlan::new(
            seed,
            0,
            workload,
            NonZeroUsize::MIN,
            NonZeroUsize::new(batch_size).unwrap(),
        );
        let mut total_ops = 0u64;
        let mut write_batch = 0u64;
        loop {
            total_ops += 1;
            let operation = replay.next_operation(initial_keys);
            if matches!(operation, Operation::Write) {
                replay.record_write_result(write_batch, true).unwrap();
                write_batch += 1;
            }
            if matches!(operation, Operation::Read { index } if index >= initial_keys) {
                break;
            }
            assert!(total_ops < 256, "replay should reach an appended-key read");
        }

        let (url, state) = spawn_store_harness().await;
        let keyspace = Keyspace::from_u64_namespace(42, DEFAULT_KEY_LEN)
            .expect("test keyspace should validate");
        state
            .lock()
            .expect("store state lock")
            .available_keys
            .insert(keyspace.inserted_key(0).to_vec());

        let mut args = sample_args();
        args.client.store_url = url;
        args.keys = NonZeroU64::new(initial_keys).unwrap();
        args.ops = NonZeroU64::new(total_ops).unwrap();
        args.batch_size = NonZeroUsize::new(batch_size).unwrap();
        args.concurrency = NonZeroUsize::new(1).unwrap();
        args.key_dist = KeyDistribution::Latest;
        args.latest_window = NonZeroU64::new(10).unwrap();
        args.latest_prob = 1.0;
        args.read_ratio = Some(mix.read_ratio);
        args.write_ratio = Some(mix.write_ratio);
        args.scan_ratio = Some(mix.scan_ratio);
        args.seed = seed;
        args.progress_interval_secs = 0;

        let config = Config::try_from(args).expect("latest config should validate");
        let report = run_workload(config)
            .await
            .expect("latest benchmark should succeed");

        assert_eq!(report.errors, 0);
        assert_eq!(report.read_misses, 0);
        assert!(report.reads > 0);
        assert!(report.writes > 0);
        assert!(
            state.lock().expect("store state lock").written_read_hits > 0,
            "latest replay should read a key from an earlier put"
        );
    }

    #[tokio::test]
    async fn latest_reads_do_not_target_failed_puts() {
        let initial_keys = 1u64;
        let (url, state) = spawn_store_harness().await;
        let keyspace = Keyspace::from_u64_namespace(42, DEFAULT_KEY_LEN)
            .expect("test keyspace should validate");
        {
            let mut state = state.lock().expect("store state lock");
            state
                .available_keys
                .insert(keyspace.inserted_key(0).to_vec());
            state.reject_writes = true;
        }

        let mut args = sample_args();
        args.client.store_url = url;
        args.keys = NonZeroU64::new(initial_keys).unwrap();
        args.ops = NonZeroU64::new(256).unwrap();
        args.batch_size = NonZeroUsize::new(3).unwrap();
        args.concurrency = NonZeroUsize::new(1).unwrap();
        args.key_dist = KeyDistribution::Latest;
        args.latest_window = NonZeroU64::new(10).unwrap();
        args.latest_prob = 1.0;
        args.read_ratio = Some(0.5);
        args.write_ratio = Some(0.5);
        args.scan_ratio = Some(0.0);
        args.seed = 42;
        args.progress_interval_secs = 0;

        let config = Config::try_from(args).expect("latest config should validate");
        let report = run_workload(config)
            .await
            .expect("benchmark should record failed puts");

        assert!(report.errors > 0, "failed puts should be reported");
        assert!(report.reads > 0, "benchmark should issue reads");
        assert_eq!(report.writes, 0, "rejected puts must not be counted");
        assert_eq!(
            report.read_misses, 0,
            "latest reads must not target rejected write batches"
        );
    }

    #[tokio::test]
    async fn scan_operations_send_prefix_bound_and_limit_and_count_rows() {
        let (url, ranges) = spawn_query_harness().await;
        let initial_keys = 100;
        let scan_length = NonZeroUsize::new(7).unwrap();
        let batch_size = 3;
        let mix = crate::workload::WorkloadMix {
            read_ratio: 0.0,
            write_ratio: 0.0,
            scan_ratio: 1.0,
        };
        let workload = WorkloadSpec::new(
            mix,
            scan_length,
            KeyDistribution::Uniform,
            NonZeroU64::new(5_000).unwrap(),
            0.90,
            0.99,
        )
        .expect("scan workload should validate");
        let mut plan = WorkerPlan::with_zipf_sampler(
            DEFAULT_BENCH_SEED,
            0,
            workload,
            None,
            NonZeroUsize::MIN,
            NonZeroUsize::new(batch_size).unwrap(),
        );
        let expected_start_index = match plan.next_operation(initial_keys) {
            Operation::Scan { start, .. } => start,
            operation => panic!("expected scan operation, got {operation:?}"),
        };
        let keyspace = Keyspace::from_u64_namespace(42, DEFAULT_KEY_LEN)
            .expect("test keyspace should validate");
        let expected_start = keyspace.inserted_key(expected_start_index);
        let expected_end = keyspace.scan_upper_bound(&expected_start);

        let mut args = sample_args();
        args.client.store_url = url;
        args.keys = NonZeroU64::new(initial_keys).unwrap();
        args.ops = NonZeroU64::new(1).unwrap();
        args.batch_size = NonZeroUsize::new(batch_size).unwrap();
        args.concurrency = NonZeroUsize::new(1).unwrap();
        args.scan_length = scan_length;
        args.key_dist = KeyDistribution::Uniform;
        args.read_ratio = Some(mix.read_ratio);
        args.write_ratio = Some(mix.write_ratio);
        args.scan_ratio = Some(mix.scan_ratio);
        args.progress_interval_secs = 0;

        let config = Config::try_from(args).expect("scan config should validate");
        let report = run_workload(config)
            .await
            .expect("scan-only benchmark should succeed");

        assert_eq!(
            ranges.lock().expect("range request lock").as_slice(),
            [CapturedRange {
                start: expected_start.to_vec(),
                end: expected_end.to_vec(),
                limit: Some(scan_length.get() as u32),
            }]
        );
        assert_eq!(report.operations, 1);
        assert_eq!(report.scans, 1);
        assert_eq!(report.scan_rows, 2);
        assert_eq!(report.errors, 0);
    }

    #[tokio::test]
    async fn stalled_requests_fail_within_the_request_timeout() {
        let url = spawn_stalled_query_harness().await;
        let ops = 4;

        for (read_ratio, scan_ratio) in [(1.0, 0.0), (0.0, 1.0)] {
            let mut args = sample_args();
            args.client.store_url = url.clone();
            args.client.request_timeout_ms = 100;
            args.keys = NonZeroU64::new(100).unwrap();
            args.ops = NonZeroU64::new(ops).unwrap();
            args.concurrency = NonZeroUsize::new(2).unwrap();
            args.read_ratio = Some(read_ratio);
            args.write_ratio = Some(0.0);
            args.scan_ratio = Some(scan_ratio);
            args.progress_interval_secs = 0;

            let config = Config::try_from(args).expect("bench args should be valid");
            let report = tokio::time::timeout(Duration::from_secs(10), run_workload(config))
                .await
                .expect("a stalled store must not hang the benchmark")
                .expect("timed out requests are counted and are not fatal");

            assert_eq!(report.operations, ops);
            assert_eq!(report.errors, ops);
            assert_eq!(report.reads + report.scans, 0);
        }
    }

    #[test]
    fn config_rejects_invalid_latest_probability() {
        let mut args = sample_args();
        args.latest_prob = 1.1;
        assert!(Config::try_from(args).is_err());
    }

    #[test]
    fn config_rejects_invalid_zipf_theta() {
        let mut args = sample_args();
        args.zipf_theta = 1.0;
        assert!(Config::try_from(args).is_err());
    }

    #[test]
    fn config_from_manifest_uses_manifest_values() {
        let output = Some(PathBuf::from("report.json"));
        let request_timeout = Duration::from_millis(250);
        let config =
            Config::try_from_manifest(sample_manifest(), request_timeout, output.clone(), 0)
                .expect("manifest should parse");

        assert_eq!(config.client.store_url(), "http://localhost:8080");
        assert_eq!(config.namespace, 42);
        assert_eq!(config.initial_keys.get(), 1_000);
        assert_eq!(config.total_ops.get(), 10_000);
        assert_eq!(config.concurrency.get(), 4);
        assert_eq!(config.batch_size, DEFAULT_INGEST_BATCH_SIZE);
        assert_eq!(
            config.client.request_compression(),
            RequestCompression::None
        );
        assert_eq!(config.client.request_timeout(), request_timeout);
        assert_eq!(config.scenario, Scenario::ScanHeavy);
        assert_eq!(config.workload.key_dist, KeyDistribution::Latest);
        assert_eq!(config.seed, 123);
        assert_eq!(config.progress_interval_secs, 0);
        assert_eq!(config.output, output);
    }

    #[test]
    fn config_from_manifest_rejects_generator_version_mismatch() {
        let mut manifest = sample_manifest();
        manifest.config.value_generator_version += 1;

        let err = Config::try_from_manifest(manifest, TEST_REQUEST_TIMEOUT, None, 10)
            .expect_err("version mismatch should be rejected");
        assert!(err.to_string().contains("value_generator_version"));
    }

    #[test]
    fn config_from_manifest_rejects_workload_generator_version_mismatch() {
        let mut manifest = sample_manifest();
        manifest.config.workload_generator_version -= 1;

        let err = Config::try_from_manifest(manifest, TEST_REQUEST_TIMEOUT, None, 10)
            .expect_err("workload generator version mismatch should be rejected");
        assert!(err.to_string().contains("workload_generator_version"));
    }

    #[test]
    fn config_from_current_manifest_requires_request_compression() {
        let manifest = sample_manifest();
        let mut value = serde_json::to_value(manifest).expect("manifest should serialize");
        value["config"]
            .as_object_mut()
            .expect("config should be an object")
            .remove("request_compression");

        let config = serde_json::from_value::<BenchManifest>(value)
            .map_err(anyhow::Error::from)
            .and_then(|manifest| {
                Config::try_from_manifest(manifest, TEST_REQUEST_TIMEOUT, None, 10)
            });
        let err = config.expect_err("current manifest should require request_compression");

        assert!(err.to_string().contains("request_compression"));
    }

    #[test]
    fn config_from_manifest_rejects_zero_total_ops() {
        let mut manifest = sample_manifest();
        manifest.config.total_ops = 0;

        let err = Config::try_from_manifest(manifest, TEST_REQUEST_TIMEOUT, None, 10)
            .expect_err("zero total_ops should be rejected");
        assert!(err.to_string().contains("total_ops"));
    }
}
