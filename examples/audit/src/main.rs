//! Showcase demo for tamper-evident structured Rust tracing audit logs backed by
//! Commonware QMDB and Exoware.

mod agent;
mod event;
mod layer;
mod store;
mod tui;
mod ui;

use agent::AgentSimulator;
use clap::Parser;
use commonware_runtime::{tokio as cw_tokio, Runner as _, Supervisor as _};
use layer::AuditLayer;
use std::time::Duration;
use store::{AuditError, AuditStore, VerificationReport};
use tempfile::tempdir;
use tracing_subscriber::prelude::*;
use tui::{run_tui, TuiConfig};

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

    /// Run a non-interactive scripted tamper-evidence demonstration and exit.
    #[arg(long)]
    headless: bool,
}

fn main() {
    let cli = Cli::parse();

    let (audit_layer, audit_rx) = AuditLayer::new(1024);
    let subscriber = tracing_subscriber::registry().with(audit_layer.clone());
    tracing::subscriber::set_global_default(subscriber).expect("install global tracing subscriber");

    let qmdb_dir = tempdir().expect("create ephemeral local QMDB directory");
    let runtime_cfg = cw_tokio::Config::default()
        .with_storage_directory(qmdb_dir.path().to_path_buf())
        .with_worker_threads(2);

    let namespace = cli.namespace.unwrap_or_else(|| {
        let nonce = chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0);
        format!("audit/{nonce:x}/")
    });

    let result = cw_tokio::Runner::new(runtime_cfg).start(|context| async move {
        let store = AuditStore::open(context.child("audit"), cli.store_url, namespace).await?;
        if cli.headless {
            run_headless(store, audit_rx).await
        } else {
            let cfg = TuiConfig {
                batch_size: cli.batch_size.max(1),
                flush_interval: Duration::from_millis(cli.flush_ms.max(25)),
                emit_interval: Duration::from_millis(cli.emit_ms.max(50)),
            };
            run_tui(context, store, audit_layer, audit_rx, cfg).await
        }
    });

    if let Err(err) = result {
        eprintln!("exoware-audit error: {err}");
        std::process::exit(1);
    }
}

async fn run_headless<E>(
    mut store: AuditStore<E>,
    mut audit_rx: commonware_utils::channel::mpsc::Receiver<event::AuditEvent>,
) -> Result<(), AuditError>
where
    E: commonware_runtime::Storage
        + commonware_runtime::Metrics
        + commonware_runtime::Spawner
        + commonware_runtime::Clock
        + rand::CryptoRng
        + Send
        + Sync
        + 'static,
{
    println!("=== exoware-audit (headless verification demo) ===");
    println!(
        "Backend: {} ({})",
        store.backend().mode_label(),
        store.backend().url()
    );
    println!(
        "Trust Anchor: ed25519:{}",
        hex::encode(store.public_key().as_ref())
    );

    let mut agent = AgentSimulator::default();
    agent.emit_burst(8);

    let mut batch = Vec::new();
    while let Ok(ev) = audit_rx.try_recv() {
        batch.push(ev);
    }

    let receipt = store.commit_batch(batch).await?;
    println!(
        "\n[1/7] Committed {} tracing events -> QMDB batch #{} (tip={}, {} Exoware rows, {:.2}ms)",
        receipt.committed_events.len(),
        receipt.checkpoint.payload.batch_height,
        receipt.checkpoint.payload.tip,
        receipt.exoware_rows,
        receipt.commit_latency.as_secs_f64() * 1000.0
    );
    println!(
        "      Pinned Root: 0x{}",
        hex::encode(receipt.checkpoint.payload.root)
    );

    // Target the destructive shell.exec event (index 6).
    let (target_loc, target_event) = &receipt.committed_events[6];
    println!(
        "      Target Entry: loc={target_loc} seq=#{} [{}] {} ({})",
        target_event.seq,
        target_event.level.as_str(),
        target_event.message,
        target_event.fields_summary()
    );

    let report = store.verify_entry(*target_loc).await?;
    print_report("[2/7] Honest QMDB + Exoware proof check", &report);
    assert!(report.verified, "honest audit log must verify");

    store.inject_payload_tamper(*target_loc).await?;
    let report = store.verify_entry(*target_loc).await?;
    print_report("[3/7] After [1] Payload Mutation in Exoware", &report);
    assert!(!report.verified, "mutated payload must be caught");

    store.restore_honest_store().await?;
    let report = store.verify_entry(*target_loc).await?;
    print_report("[4/7] After Restore", &report);
    assert!(report.verified, "restored payload must verify");

    store.inject_erase_tamper(*target_loc).await?;
    let report = store.verify_entry(*target_loc).await?;
    print_report("[5/7] After [2] Entry Erasure via Exoware Prune", &report);
    assert!(!report.verified, "erased entry must be caught");

    store.restore_honest_store().await?;
    store.inject_forged_root()?;
    let report = store.verify_entry(*target_loc).await?;
    print_report("[6/7] After [3] Forged Root / Rogue Signature", &report);
    assert!(!report.verified, "forged checkpoint must be rejected");

    store.restore_honest_store().await?;
    let report = store.verify_entry(*target_loc).await?;
    print_report("[7/7] Final Verification After Restore", &report);
    assert!(report.verified, "final verification must pass");

    println!("\nAll cryptographic tamper-evidence checks passed.");
    Ok(())
}

fn print_report(label: &str, report: &VerificationReport) {
    let status = if report.verified {
        "VERIFIED"
    } else {
        "TAMPER DETECTED"
    };
    println!(
        "\n{label}: [{status}] {} ({}us, {} proof siblings)",
        report.headline,
        report.latency.as_micros(),
        report.proof_siblings
    );
    println!(
        "      Pinned Root:   0x{}",
        hex::encode(report.expected_root)
    );
    match report.computed_root {
        Some(root) => println!("      Computed Root: 0x{}", hex::encode(root)),
        None => println!("      Computed Root: <unprovable: operation row missing>"),
    }
    if let Some(reason) = &report.failure_reason {
        println!("      Verifier:      {reason}");
    }
    if let (Some(expected), Some(observed)) = (&report.expected_event, &report.observed_event) {
        if expected != observed {
            println!(
                "      Original:      [{}] {} ({})",
                expected.level.as_str(),
                expected.message,
                expected.fields_summary()
            );
            println!(
                "      In Exoware:    [{}] {} ({})",
                observed.level.as_str(),
                observed.message,
                observed.fields_summary()
            );
        }
    }
    for step in &report.steps {
        let tag = if step.passed { "PASS" } else { "FAIL" };
        println!("      [{tag}] {}: {}", step.label, step.detail);
    }
}
