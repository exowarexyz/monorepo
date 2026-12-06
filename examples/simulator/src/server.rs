//! HTTP server entrypoints.

use crate::{RocksConfig, RocksEngineConfig, RocksStore};
use axum::{
    routing::get,
    serve::{Listener, ListenerExt},
    Router,
};
use exoware_sdk::{transport::set_tcp_nodelay, PreferZstdLayer};
use exoware_server::{connect_stack, AppState};
use std::{net::SocketAddr, num::NonZeroU32, path::Path, sync::Arc, time::Duration};
use tower_http::cors::CorsLayer;
use tracing::{info, warn};

pub const CMD: &str = "server";
pub const RUN_CMD: &str = "run";

async fn health() -> &'static str {
    "ok"
}

/// Default for `--max-open-files`.
pub const DEFAULT_MAX_OPEN_FILES: NonZeroU32 = NonZeroU32::new(16_384).unwrap();

/// Store options for the served simulator. Every commit group adds a log SST and a state SST. The
/// log merge and state compaction reduce their number in the background, and RocksDB's cache of
/// open tables is sized from `max_open_files` in case either falls behind. Under pressure the
/// table cache closes the rarely read log files and keeps the state files every point read probes.
/// The process open-file limit must cover `max_open_files`, and a table that is being read stays
/// open beyond the cache.
fn store_config(max_open_files: NonZeroU32) -> RocksConfig {
    if let Ok(limit) = rlimit::Resource::NOFILE.get_soft() {
        if limit <= u64::from(max_open_files.get()) {
            warn!(
                limit,
                max_open_files, "open-file limit is below the open-table cap, raise ulimit -n"
            );
        }
    }
    RocksConfig {
        engine: RocksEngineConfig {
            max_open_files: Some(max_open_files),
            ..Default::default()
        },
        ..Default::default()
    }
}

/// The simulator's routes, shared by [`run`] and [`open_temp`] so tests serve the same stack.
fn app(engine: RocksStore) -> Router {
    Router::new()
        .route("/health", get(health))
        .fallback_service(connect_stack(AppState::new(Arc::new(engine))))
        .layer(PreferZstdLayer)
        .layer(CorsLayer::very_permissive())
}

/// Run the store simulator until the process is interrupted.
pub async fn run(
    directory: &Path,
    port: u16,
    max_open_files: NonZeroU32,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let app = app(RocksStore::open(
        directory,
        Some(store_config(max_open_files)),
    )?);

    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    info!(%addr, directory = %directory.display(), "store simulator listening");
    let listener = tokio::net::TcpListener::bind(addr)
        .await?
        .tap_io(set_tcp_nodelay);
    exoware_server::ingest::transport::serve(listener, app, std::future::pending()).await?;
    Ok(())
}

/// Used by integration tests: bind an ephemeral port and return the base URL.
///
/// The server runs on a temporary data directory owned by the store
/// ([`RocksStore::open_owned`]), deleted only after the database has fully closed.
pub async fn open_temp(
) -> Result<(tokio::task::JoinHandle<()>, String), Box<dyn std::error::Error + Send + Sync>> {
    let (handle, url, _store) = open_temp_with_store().await?;
    Ok((handle, url))
}

/// Like [`open_temp`], and also returns the server's store, so a test can reach what the API
/// does not expose.
pub async fn open_temp_with_store() -> Result<
    (tokio::task::JoinHandle<()>, String, RocksStore),
    Box<dyn std::error::Error + Send + Sync>,
> {
    let data_dir = tempfile::tempdir()?;
    let store = RocksStore::open_owned(data_dir, Some(store_config(DEFAULT_MAX_OPEN_FILES)))?;
    let app = app(store.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await?
        .tap_io(set_tcp_nodelay);
    let port = listener.local_addr()?.port();
    let url = format!("http://127.0.0.1:{port}");
    let handle = tokio::spawn(async move {
        let _ =
            exoware_server::ingest::transport::serve(listener, app, std::future::pending()).await;
    });
    wait_for_health(&url).await?;
    Ok((handle, url, store))
}

/// Poll until `GET {base}/health` succeeds (same contract as production query workers).
async fn wait_for_health(base: &str) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let health = format!("{base}/health");
    let client = reqwest::Client::new();
    for _ in 0..200 {
        if client
            .get(&health)
            .send()
            .await
            .ok()
            .is_some_and(|r| r.status().is_success())
        {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    Err(format!("store simulator did not become ready at {health}").into())
}
