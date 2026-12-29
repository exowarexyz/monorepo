# exoware-audit

Tamper-evident structured Rust `tracing` audit logs committed with Commonware QMDB and stored in Exoware.

## Quickstart

Run against an embedded local `exoware-simulator` (backed by an ephemeral RocksDB directory that cleans up on exit):

```sh
cargo run -p exoware-audit
```

Point at a live Exoware Store endpoint instead of the embedded simulator:

```sh
cargo run -p exoware-audit -- --store-url https://your-exoware-store.example --namespace audit/prod/
```

## CLI Options

- `--store-url <URL>`: Connect to an existing Exoware Store endpoint instead of starting the embedded simulator.
- `--namespace <PREFIX>`: Override the Exoware key prefix (defaults to a fresh per-session prefix).
- `--batch-size <N>`: Maximum events per QMDB + Exoware commit batch (default `8`).
- `--flush-ms <MS>`: Maximum batch flush interval in milliseconds (default `200`).
- `--emit-ms <MS>`: Simulated agent event interval in milliseconds (default `450`).
