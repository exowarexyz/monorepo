//! Standalone Ethereum JSON-RPC server (`evm-rpc`) backed by an Exoware Store.

use alloy_eips::eip7840::BlobParams;
use alloy_primitives::B256;
use clap::Parser;
use exoware_evm::{
    parse_spec_id, ChainIdentity, ForkSchedule, Reader, RpcConfig, RpcServer, StandardEvmRules,
    StoreConfig, PUBLIC_NAMESPACES,
};
use std::{
    collections::BTreeSet,
    net::{IpAddr, SocketAddr},
    time::Duration,
};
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

    /// Key namespace prefix in the Store (must match the writer's prefix).
    #[arg(long, alias = "store-prefix", env = "EVM_RPC_PREFIX")]
    prefix: Option<String>,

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

    /// Trust the rightmost X-Forwarded-For header for per-client limits.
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

    /// How often to ask the Store for the newest block, in milliseconds, next to the subscription
    /// that reports new blocks. `latest` can lag by this long if the subscription stalls.
    #[arg(long, env = "EVM_RPC_HEAD_POLL_MS", default_value_t = 2_000)]
    head_poll_ms: u64,

    /// Memory for recent blocks, in bytes (0 = keep none).
    #[arg(long, env = "EVM_RPC_RECENT_BLOCK_BYTES", default_value_t = 64 * 1024 * 1024)]
    recent_block_bytes: usize,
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
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let spec =
        parse_spec_id(&cli.spec).ok_or_else(|| format!("unknown EVM spec '{}'", cli.spec))?;

    let store_config = StoreConfig {
        url: cli.store_url,
        write_url: None,
        prefix: cli.prefix,
    };
    Reader::check_transport(&store_config, cli.allow_insecure_store).await?;

    let chain = ChainIdentity::new(cli.chain_id, cli.genesis_hash);
    let reader = Reader::connect(&store_config, chain)?;
    reader.check_chain().await?;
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

    let config = RpcConfig {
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

    let server = RpcServer::new(reader, rules, config);
    let addr = SocketAddr::from((cli.host, cli.port));
    let (_, serve_fut) = server.bind(addr).await?;
    tokio::select! {
        res = serve_fut => { res?; }
        _ = tokio::signal::ctrl_c() => {
            tracing::info!("shutting down evm-rpc");
        }
    }
    Ok(())
}
