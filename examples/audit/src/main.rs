//! Tamper-evident structured Rust tracing audit log backed by Commonware QMDB and Exoware.

use clap::Parser;
use commonware_runtime::{tokio as cw_tokio, Runner as _, Supervisor as _};
use tempfile::tempdir;
use tracing_subscriber::prelude::*;

mod agent;

mod event;

mod layer;
use layer::AuditLayer;

mod store;
use store::{AuditError, AuditStore, StoreActor};

mod tui;
use tui::{AuditApp, TuiConfig};

mod ui;

/// Tamper-evident tracing audit log backed by Commonware QMDB and Exoware.
#[derive(Debug, Parser)]
#[command(
    name = "exoware-audit",
    about = "Tamper-evident structured tracing audit logs backed by Commonware QMDB + Exoware"
)]
struct Cli {
    /// Optional live Exoware Store URL (defaults to an embedded local exoware-simulator).
    #[arg(long)]
    store_url: Option<String>,

    /// Key namespace prefix inside Exoware Store (defaults to a fresh per-session prefix).
    #[arg(long)]
    namespace: Option<String>,

    /// Maximum number of tracing events per QMDB + Exoware batch.
    #[arg(long, default_value_t = 8)]
    batch_size: usize,

    /// Maximum wait in milliseconds before flushing a partial batch.
    #[arg(long, default_value_t = 200)]
    flush_ms: u64,

    /// Simulated agent event emission interval in milliseconds.
    #[arg(long, default_value_t = 450)]
    emit_ms: u64,
}

fn main() -> Result<(), AuditError> {
    let cli = Cli::parse();

    let (audit_layer, audit_rx) = AuditLayer::new(1024);
    let subscriber = tracing_subscriber::registry().with(audit_layer.clone());
    tracing::subscriber::set_global_default(subscriber)?;

    let qmdb_dir = tempdir()?;
    let runtime_cfg = cw_tokio::Config::default()
        .with_storage_directory(qmdb_dir.path().to_path_buf())
        .with_worker_threads(2);

    let namespace = cli.namespace.unwrap_or_else(|| {
        let nonce = chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0);
        format!("audit/{nonce:x}/")
    });

    cw_tokio::Runner::new(runtime_cfg).start(|context| async move {
        let store = AuditStore::open(context.child("audit"), cli.store_url, namespace).await?;
        let metadata = store.metadata();
        let (cmd_tx, update_rx) = StoreActor::spawn(&context, store);
        let cfg = TuiConfig::clamped(cli.batch_size, cli.flush_ms, cli.emit_ms);
        AuditApp::new(metadata, cmd_tx, audit_layer, cfg)
            .run(context, audit_rx, update_rx)
            .await
    })
}
