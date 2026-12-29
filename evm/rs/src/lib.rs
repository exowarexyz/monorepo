//! EVM history writer, reader, execution engine, and Ethereum JSON-RPC server backed by the
//! Exoware Store.
//!
//! ```text
//! exoware-evm
//! ├── Writer      Stage EVM rows into a caller-owned StoreWriteBatch
//! ├── Reader      Query blocks, transactions, receipts, logs, and state at a published block
//! ├── Execution   Run calls, estimate gas, create access lists, and replay blocks for tracing
//! └── Server      Serve Ethereum JSON-RPC over HTTP and WebSocket
//! ```
//!
//! A chain stages deterministic EVM rows alongside its existing Exoware writes, then points any
//! number of standalone [`RpcServer`] replicas at the Store without adding consensus peers.

mod blocks;
pub mod execution;
mod head;
pub mod logs;
mod metrics;
pub mod prepared;
pub mod reader;
mod recent;
mod rows;
pub mod rpc;
pub mod schema;
pub mod state;
pub mod store;
pub mod types;
pub mod writer;

pub use execution::{
    call::CallReads,
    parse_spec_id,
    sim::{CallTx, Outcome, Runner, SimContext, SimMode},
    simpool::{Blocking, Cancel, CancelOnDrop, DbError, PoolError, Seat, SimPool},
    standard_next_base_fee,
    trace::Executor,
    ExecutionError, ExecutionRules, ForkActivation, ForkSchedule, StandardEvmRules,
};
pub use logs::{DEFAULT_LOG_MEMORY_BYTES, MAX_LOG_BYTES, MAX_LOG_CANDIDATES, MAX_LOG_RESULTS};
pub use prepared::{
    ChainCodec, CustomBlockInput, CustomReceiptInput, DecodedTxMeta, EthereumCodec, PrepareError,
    PreparedBlock,
};
pub use reader::{ChainMatch, ReadError, Reader, DEFAULT_CODE_CACHE_BYTES};
pub use rpc::{
    Builtin, ExtensionError, MethodContext, MethodSpec, Override, PoolContent, ReadOnlyExtensions,
    RpcBuilder, RpcConfig, RpcError, RpcExtensions, RpcMethod, RpcModule, RpcParams, RpcResult,
    RpcServer, NAMESPACES, PUBLIC_NAMESPACES,
};
pub use schema::{Malformed, FORMAT_VERSION};
pub use state::HistoricalDatabase;
pub use store::{ConnectError, StoreConfig, DEFAULT_READ_CONCURRENCY};
pub use types::{
    alloc_from_alloy_genesis, AccountDiff, BlockRecord, ChainIdentity, CodeDiff, GenesisAccount,
    HeaderRecord, StateDiff, StorageDiff, TxLocation,
};
pub use writer::{WriteError, Writer};
