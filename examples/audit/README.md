# exoware-audit

Tamper-evident structured Rust `tracing` audit logs committed with Commonware QMDB and stored in Exoware, complete with an interactive `ratatui` TUI and real cryptographic tamper lab.

## Quickstart

Run the interactive TUI (starts an embedded local `exoware-simulator` backed by an ephemeral RocksDB directory that cleans up on exit):

```sh
cargo run -p exoware-audit
```

Run the non-interactive scripted verification demo without a TTY:

```sh
cargo run -p exoware-audit -- --headless
```

Point at a live Exoware Store endpoint instead of the embedded simulator:

```sh
cargo run -p exoware-audit -- --store-url https://your-exoware-store.example --namespace audit/prod/
```

## Architecture

- **`src/layer.rs` (`AuditLayer`)**: Non-blocking `tracing_subscriber::Layer` capturing structured `audit::*` events (level, target, agent span metadata, action, message, and sorted key-value fields) over a bounded channel without stalling emitting threads.
- **`src/event.rs`**: Canonical `commonware-codec` binary encoding for `AuditEvent` and `SignedCheckpoint` (Ed25519 over `_COMMONWARE_EXOWARE_AUDIT_CHECKPOINT`).
- **`src/store.rs` (`AuditStore`)**: Appends each flushed batch into a local Commonware Keyless QMDB (`commonware-storage`), authenticates and uploads the operation rows, Merkle nodes, and watermark atomically to Exoware via `exoware-qmdb`, pins the Ed25519-signed MMR root locally, and performs fresh proof verification (`OperationRangeProof` + `OperationMultiProof`) directly against Exoware.
- **`src/agent.rs`**: Simulated autonomous agents emitting realistic `tracing::info!`, `warn!`, and `error!` audit events (file reads/writes, SQL tool calls, API requests, policy checks, and blocked shell commands).
- **`src/tui.rs` & `src/ui.rs`**: 20 FPS interactive `ratatui` interface featuring a live throughput sparkline, commit pulse, Merkle root chain ticker, proof inspector, and forensic tamper diff view.

## Interactive Keybindings

| Key | Action |
| --- | --- |
| `j` / `k` or `↓` / `↑` | Select an audit log entry and verify its QMDB proof |
| `G` / `End` | Resume live tail-follow on the newest events |
| `v` | Flush pending batch and run a fresh cryptographic verification against Exoware |
| `b` | Emit a 12-event agent burst through `tracing` |
| `1` | **Mutate Log**: overwrite a stored Exoware operation row with a forged benign event -> verifier catches digest/root mismatch |
| `2` | **Erase Log**: prune an operation row from Exoware -> verifier catches the missing row and broken proof |
| `3` | **Forge Root**: present a forged checkpoint signed by a rogue key -> Ed25519 trust anchor rejects it |
| `r` | Restore the honest Exoware store rows and re-verify |
| `p` | Pause or resume simulated agent event emission |
| `q` / `Ctrl-C` | Quit and clean up ephemeral storage |

## CLI Options

- `--store-url <URL>`: Connect to an existing Exoware Store endpoint instead of starting the embedded simulator.
- `--namespace <PREFIX>`: Override the Exoware key prefix (defaults to a fresh per-session prefix).
- `--batch-size <N>`: Maximum events per QMDB + Exoware commit batch (default `8`).
- `--flush-ms <MS>`: Maximum batch flush interval in milliseconds (default `200`).
- `--emit-ms <MS>`: Simulated agent event interval in milliseconds (default `450`).
- `--headless`: Run the deterministic commit -> verify -> tamper -> restore sequence and exit.
