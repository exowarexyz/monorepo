# exoware-evm

Store finalized EVM history in Exoware Store and serve standard Ethereum JSON-RPC
without adding consensus peers.

The [Rust crate](./rs/README.md) provides a composable block/state writer, a
publication-gated historical reader and `evm2` database, an execution and tracing
engine with pluggable chain rules, and a standalone HTTP + WebSocket Ethereum
JSON-RPC server (`evm-rpc`).
