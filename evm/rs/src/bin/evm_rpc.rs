//! Standalone Ethereum JSON-RPC server (`evm-rpc`) backed by an Exoware Store.

use alloy_eips::eip7840::BlobParams;
use alloy_primitives::B256;
use axum::{
    http::{header, StatusCode},
    response::IntoResponse,
    routing::get,
    Router,
};
use clap::Parser;
use exoware_evm::{
    parse_spec_id, ChainIdentity, ChainMatch, ForkSchedule, Reader, RpcConfig, RpcExtensions,
    RpcServer, StandardEvmRules, StoreConfig, Submission, DEFAULT_CODE_CACHE_BYTES,
    DEFAULT_LOG_MEMORY_BYTES, DEFAULT_READ_CONCURRENCY, PUBLIC_NAMESPACES,
};
use prometheus_client::{encoding::text, registry::Registry};
use std::{
    collections::BTreeSet,
    future::IntoFuture as _,
    net::{IpAddr, SocketAddr},
    num::NonZeroUsize,
    process::ExitCode,
    sync::Arc,
    time::Duration,
};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "evm-rpc",
    version,
    about = "Standalone Ethereum JSON-RPC server (HTTP + WebSocket) backed by an Exoware Store."
)]
struct Cli {
    /// Exoware Store base URL (http:// or https://).
    #[arg(long, env = "EVM_RPC_STORE_URL")]
    store_url: String,

    /// Trusted live validator feed (HTTPS or loopback HTTP). Omit for read-only RPC.
    #[arg(long, env = "EVM_RPC_SUBMISSION_SOURCE")]
    submission_source: Option<url::Url>,

    /// Key namespace prefix in the Store (must match the writer's prefix).
    #[arg(long, alias = "prefix", env = "EVM_RPC_PREFIX")]
    store_prefix: Option<String>,

    /// Allow plain http:// to non-local hosts.
    #[arg(long, env = "EVM_RPC_ALLOW_INSECURE_STORE", default_value_t = false)]
    allow_insecure_store: bool,

    /// EIP-155 chain ID.
    #[arg(long, env = "EVM_RPC_CHAIN_ID")]
    chain_id: u64,

    /// 32-byte hex genesis fingerprint (`0x...`) matching the Store's `META/chain` marker.
    #[arg(long, env = "EVM_RPC_GENESIS_HASH")]
    genesis_hash: B256,

    /// Active EVM hardfork spec (e.g. osaka, prague, cancun, shanghai, london).
    #[arg(long, env = "EVM_RPC_SPEC", default_value = "osaka")]
    spec: String,

    /// Forks that change only blob parameters, comma-separated, each as
    /// `timestamp:target:max:update-fraction` (default: those of mainnet, Sepolia, and Hoodi, by
    /// chain ID, and none for other chains). They need `--spec osaka`.
    #[arg(long, env = "EVM_RPC_BLOB_FORKS", value_delimiter = ',', value_parser = parse_blob_fork)]
    blob_forks: Option<Vec<(u64, BlobParams)>>,

    /// Address to bind on.
    #[arg(long, env = "EVM_RPC_HOST", default_value = "127.0.0.1")]
    host: IpAddr,

    /// Port to serve HTTP and WebSocket JSON-RPC on.
    #[arg(long, env = "EVM_RPC_PORT", default_value_t = 8545)]
    port: u16,

    /// Comma-separated JSON-RPC namespaces to expose (default: eth,net,web3).
    #[arg(long, env = "EVM_RPC_NAMESPACES")]
    namespaces: Option<String>,

    /// Trust the rightmost X-Forwarded-For header for per-client limits. The limit on connections
    /// for each client does not apply then.
    #[arg(long, env = "EVM_RPC_TRUST_FORWARDED_FOR", default_value_t = false)]
    trust_forwarded_for: bool,

    /// Allowed CORS origins (repeatable; empty allows any origin).
    #[arg(
        long = "cors-origin",
        env = "EVM_RPC_CORS_ORIGINS",
        value_delimiter = ','
    )]
    cors_origins: Vec<String>,

    /// Per-client weighted rate limit (units/sec; 0 disables).
    #[arg(long, env = "EVM_RPC_RATE_LIMIT_PER_SEC", default_value_t = 500)]
    rate_limit_per_sec: u32,

    /// Maximum gas allowed per `eth_call` / `eth_estimateGas`.
    #[arg(long, env = "EVM_RPC_GAS_CAP", default_value_t = 50_000_000)]
    gas_cap: u64,

    /// Maximum block span for `eth_getLogs` (0 = unlimited).
    #[arg(long, env = "EVM_RPC_MAX_LOG_BLOCKS", default_value_t = 10_000)]
    max_log_blocks: u64,

    /// Maximum logs returned by one `eth_getLogs` call.
    #[arg(long, env = "EVM_RPC_MAX_LOG_RESULTS", default_value_t = 10_000)]
    max_log_results: usize,

    /// Maximum blocks spanned by one `trace_filter` call.
    #[arg(long, env = "EVM_RPC_MAX_TRACE_BLOCKS", default_value_t = 100)]
    max_trace_blocks: u64,

    /// Time between two checks for the newest block, in milliseconds, next to the subscription that
    /// reports new blocks. If the subscription stalls, `latest` can lag by this time and that of a
    /// check, or longer if checks fail.
    #[arg(long, env = "EVM_RPC_HEAD_POLL_MS", default_value_t = 2_000)]
    head_poll_ms: u64,

    /// Memory for recent blocks, in bytes (0 = keep none).
    #[arg(long, env = "EVM_RPC_RECENT_BLOCK_BYTES", default_value_t = 64 * 1024 * 1024)]
    recent_block_bytes: usize,

    /// Maximum calls and traces that use the CPU at once (default: half of the cores, from 2 to 32).
    #[arg(long, env = "EVM_RPC_MAX_SIMULATIONS")]
    max_simulations: Option<NonZeroUsize>,

    /// Maximum threads for calls and traces, most of which wait for the Store (default: 8 for each
    /// of --max-simulations, up to 256). Never fewer than --max-simulations.
    #[arg(long, env = "EVM_RPC_MAX_SIMULATION_THREADS")]
    max_simulation_threads: Option<usize>,

    /// Maximum calls and traces one client has at once. Further ones wait (default: a quarter of the
    /// threads). A client alone uses every free CPU slot. Clients that wait for one take turns.
    #[arg(long, env = "EVM_RPC_MAX_SIMULATIONS_PER_CLIENT")]
    max_simulations_per_client: Option<NonZeroUsize>,

    /// Maximum Store reads in flight.
    #[arg(long, env = "EVM_RPC_STORE_READ_CONCURRENCY", default_value_t = DEFAULT_READ_CONCURRENCY)]
    store_read_concurrency: usize,

    /// Memory for the logs that running queries have found, in bytes.
    #[arg(long, env = "EVM_RPC_LOG_MEMORY_BYTES", default_value_t = DEFAULT_LOG_MEMORY_BYTES)]
    log_memory_bytes: usize,

    /// Memory for contract code, in bytes (0 = keep none).
    #[arg(long, env = "EVM_RPC_CODE_CACHE_BYTES", default_value_t = DEFAULT_CODE_CACHE_BYTES)]
    code_cache_bytes: usize,

    /// Address to serve Prometheus metrics on, at `GET /metrics` (default: not served). Anyone who
    /// can reach it can read them, and it has no limits, so use one that only a private network reaches.
    #[arg(long, env = "EVM_RPC_METRICS_ADDR")]
    metrics_addr: Option<SocketAddr>,
}

/// Serves `registry` at `GET /metrics`.
fn metrics_router(registry: Registry) -> Router {
    let registry = Arc::new(registry);
    let scrape = move || async move {
        let mut body = String::new();
        match text::encode(&mut body, &registry) {
            Ok(()) => {
                let content = "application/openmetrics-text; version=1.0.0; charset=utf-8";
                ([(header::CONTENT_TYPE, content)], body).into_response()
            }
            Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    };
    Router::new().route("/metrics", get(scrape))
}

fn parse_blob_fork(fork: &str) -> Result<(u64, BlobParams), String> {
    let numbers: Result<Vec<u64>, _> = fork.split(':').map(|part| part.trim().parse()).collect();
    match numbers.as_deref() {
        Ok(&[timestamp, target, max, fraction]) if fraction > 0 && target <= max => {
            let params = BlobParams {
                target_blob_count: target,
                max_blob_count: max,
                update_fraction: fraction.into(),
                ..BlobParams::osaka()
            };
            Ok((timestamp, params))
        }
        _ => Err("want timestamp:target:max:update-fraction, with target up to max".into()),
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    match run(Cli::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("evm-rpc failed: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let spec =
        parse_spec_id(&cli.spec).ok_or_else(|| format!("unknown EVM spec '{}'", cli.spec))?;

    let store_config = StoreConfig {
        url: cli.store_url,
        prefix: cli.store_prefix,
    };
    Reader::check_transport(&store_config, cli.allow_insecure_store).await?;

    let chain = ChainIdentity::new(cli.chain_id, cli.genesis_hash);
    let reader = Reader::connect(&store_config, chain)?
        .with_read_concurrency(cli.store_read_concurrency)
        .with_log_memory(cli.log_memory_bytes)
        .with_code_cache(cli.code_cache_bytes);
    if reader.check_chain().await? == ChainMatch::Uninitialized {
        tracing::warn!(
            prefix = store_config.prefix.unwrap_or_default(),
            "no chain under this store prefix yet, so there are no blocks to serve until one starts"
        );
    }
    let mut rules = StandardEvmRules::new(cli.chain_id, ForkSchedule::fixed(spec));
    if let Some(forks) = cli.blob_forks {
        rules = rules.with_blob_forks(forks);
    }

    let namespaces: BTreeSet<String> = match cli.namespaces {
        Some(list) => list
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect(),
        None => PUBLIC_NAMESPACES.iter().map(|s| (*s).to_owned()).collect(),
    };

    let mut config = RpcConfig {
        namespaces,
        trust_forwarded_for: cli.trust_forwarded_for,
        cors_origins: cli.cors_origins,
        rate_limit_per_sec: cli.rate_limit_per_sec,
        gas_cap: cli.gas_cap,
        max_log_blocks: cli.max_log_blocks,
        max_log_results: cli.max_log_results,
        max_trace_blocks: cli.max_trace_blocks,
        head_poll_interval: Duration::from_millis(cli.head_poll_ms),
        recent_block_bytes: cli.recent_block_bytes,
        ..RpcConfig::default()
    };
    let cpus = cli
        .max_simulations
        .map_or(config.max_simulations, NonZeroUsize::get);
    config = config.with_simulations(cpus, cli.max_simulation_threads);
    if let Some(calls) = cli.max_simulations_per_client {
        config.max_simulations_per_client = calls.get();
    }

    let addr = SocketAddr::from((cli.host, cli.port));
    if let Some(source) = cli.submission_source {
        let submit = Submission::new(chain, source)?;
        let server = RpcServer::with_extensions(reader, rules, submit, config);
        serve(server, addr, cli.metrics_addr).await
    } else {
        serve(
            RpcServer::new(reader, rules, config),
            addr,
            cli.metrics_addr,
        )
        .await
    }
}

async fn serve<X: RpcExtensions>(
    server: RpcServer<StandardEvmRules, X>,
    addr: SocketAddr,
    metrics_addr: Option<SocketAddr>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if let Some(addr) = metrics_addr {
        let listener = TcpListener::bind(addr).await?;
        tracing::info!(local = %listener.local_addr()?, "evm-rpc metrics listening");
        let mut registry = Registry::with_prefix("evm_rpc");
        server.register_metrics(&mut registry);
        // Serves until the process ends.
        tokio::spawn(axum::serve(listener, metrics_router(registry)).into_future());
    }
    let (_, serve_fut) = server.bind(addr).await?;
    tokio::select! {
        res = serve_fut => { res?; }
        _ = tokio::signal::ctrl_c() => {
            tracing::info!("shutting down evm-rpc");
        }
    }
    Ok(())
}
