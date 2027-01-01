# exoware-evm

Index the EVM and serve Ethereum JSON-RPC.

The [Rust crate](./rs/README.md) indexes finalized blocks and state through the
Exoware API. Run an RPC server over that index to query logs, simulate calls,
and trace transactions.

The [TypeScript client](./ts/README.md) connects to the server with viem.
On Commonware networks that accept native `0x7a` transactions, it also signs
and submits transactions with post-quantum keys.
