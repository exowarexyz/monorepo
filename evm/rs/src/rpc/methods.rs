//! Typed JSON-RPC method descriptors for every built-in Ethereum method and user-defined custom
//! methods.
//!
//! Built-in methods are exposed as zero-sized marker types in [`crate::rpc::methods`] (for
//! example [`EthGasPrice`], [`EthCall`], [`EthGetBalance`], [`EthGetLogs`], and
//! [`EthSimulateV1`]). Passing a built-in descriptor to [`RpcBuilder::method`](crate::RpcBuilder::method)
//! or [`RpcBuilder::wrap`](crate::RpcBuilder::wrap) locks the method name, parameter types,
//! output type, and default rate-limit cost at compile time.
//!
//! Custom methods can either implement [`RpcMethod`] for a shared typed contract or be registered
//! inline with a `&'static str` method name.

use crate::rpc::params::RpcParams;
use alloy_eips::{BlockId, BlockNumberOrTag};
use alloy_primitives::{Address, Bytes, B256, U256, U64};
use alloy_rpc_types_eth::{
    simulate::{SimulatePayload, SimulatedBlock},
    state::StateOverride,
    AccessListResult, Block, BlockOverrides, EIP1186AccountProofResponse, FeeHistory, Filter,
    FilterChanges, Header, Index, Log, SyncStatus, Transaction, TransactionReceipt,
    TransactionRequest,
};
use alloy_rpc_types_trace::{
    filter::TraceFilter as AlloyTraceFilter,
    geth::{GethDebugTracingCallOptions, GethDebugTracingOptions, GethTrace, TraceResult},
    parity::LocalizedTransactionTrace,
};
use alloy_rpc_types_txpool::{
    TxpoolContent as AlloyTxpoolContent, TxpoolContentFrom as AlloyTxpoolContentFrom,
    TxpoolInspect as AlloyTxpoolInspect, TxpoolStatus as AlloyTxpoolStatus,
};
use alloy_serde::JsonStorageKey;
use serde::Serialize;

/// Typed contract for a JSON-RPC method (built-in or user-defined).
///
/// Implement this trait on a zero-sized marker struct to define a reusable custom JSON-RPC method:
///
/// ```rust,no_run
/// use alloy_primitives::{Address, U256};
/// use exoware_evm::rpc::RpcMethod;
///
/// pub struct MyGetScore;
///
/// impl RpcMethod for MyGetScore {
///     const NAME: &'static str = "mychain_getScore";
///     const COST: u32 = 2;
///     type Params = (Address,);
///     type Output = U256;
/// }
/// ```
pub trait RpcMethod: Send + Sync + 'static {
    /// Wire JSON-RPC method name (for example `"eth_gasPrice"` or `"mychain_getState"`).
    const NAME: &'static str;
    /// Default rate-limit weight charged per invocation.
    const COST: u32 = 1;
    /// Positional parameter tuple (or `()` / [`serde_json::Value`]).
    type Params: RpcParams;
    /// JSON-serializable return type.
    type Output: Serialize + Send + 'static;
}

mod sealed {
    pub trait Sealed {}
}

/// Sealed marker trait implemented only by built-in descriptors in [`crate::rpc::methods`].
///
/// Used by [`RpcBuilder::wrap`](crate::RpcBuilder::wrap) so conditional overrides and typed
/// parameter rewrites can only target built-in methods that exist on the server.
pub trait Builtin: RpcMethod<Params: Serialize> + sealed::Sealed {}

/// Reserved WebSocket lifecycle methods that cannot be overridden via [`crate::RpcBuilder`].
pub(crate) const RESERVED_WS_METHODS: &[&str] = &["eth_subscribe", "eth_unsubscribe"];

macro_rules! builtin_methods {
    ($(
        #[doc = $doc:literal]
        $Type:ident = $name:literal $params:ty => $out:ty $(, cost $cost:literal)?;
    )+) => {
        $(
            #[doc = $doc]
            #[derive(Clone, Copy, Debug)]
            pub struct $Type;

            impl RpcMethod for $Type {
                const NAME: &'static str = $name;
                $(const COST: u32 = $cost;)?
                type Params = $params;
                type Output = $out;
            }

            impl sealed::Sealed for $Type {}
            impl Builtin for $Type {}
        )+

        /// All built-in `(method_name, default_rate_limit_cost)` entries.
        pub const ALL: &[(&str, u32)] = &[
            $(($name, <$Type as RpcMethod>::COST)),+
        ];
    };
}

builtin_methods! {
    // web3
    #[doc = "`web3_clientVersion`"]
    Web3ClientVersion = "web3_clientVersion" () => String;
    #[doc = "`web3_sha3`"]
    Web3Sha3 = "web3_sha3" (Bytes,) => B256;

    // net
    #[doc = "`net_version`"]
    NetVersion = "net_version" () => String;
    #[doc = "`net_listening`"]
    NetListening = "net_listening" () => bool;
    #[doc = "`net_peerCount`"]
    NetPeerCount = "net_peerCount" () => U64;

    // txpool
    #[doc = "`txpool_status`"]
    TxpoolStatus = "txpool_status" () => AlloyTxpoolStatus;
    #[doc = "`txpool_content`"]
    TxpoolContent = "txpool_content" () => AlloyTxpoolContent, cost 50;
    #[doc = "`txpool_contentFrom`"]
    TxpoolContentFrom = "txpool_contentFrom" (Address,) => AlloyTxpoolContentFrom, cost 10;
    #[doc = "`txpool_inspect`"]
    TxpoolInspect = "txpool_inspect" () => AlloyTxpoolInspect, cost 50;

    // eth: chain, state, and fees
    #[doc = "`eth_chainId`"]
    EthChainId = "eth_chainId" () => U64;
    #[doc = "`eth_blockNumber`"]
    EthBlockNumber = "eth_blockNumber" () => U64;
    #[doc = "`eth_syncing`"]
    EthSyncing = "eth_syncing" () => SyncStatus;
    #[doc = "`eth_hashrate`"]
    EthHashrate = "eth_hashrate" () => U64;
    #[doc = "`eth_blobBaseFee`"]
    EthBlobBaseFee = "eth_blobBaseFee" () => U256;
    #[doc = "`eth_accounts`"]
    EthAccounts = "eth_accounts" () => Vec<Address>;
    #[doc = "`eth_mining`"]
    EthMining = "eth_mining" () => bool;
    #[doc = "`eth_protocolVersion`"]
    EthProtocolVersion = "eth_protocolVersion" () => U64;
    #[doc = "`eth_gasPrice`"]
    EthGasPrice = "eth_gasPrice" () => U256;
    #[doc = "`eth_maxPriorityFeePerGas`"]
    EthMaxPriorityFeePerGas = "eth_maxPriorityFeePerGas" () => U256;
    #[doc = "`eth_feeHistory`"]
    EthFeeHistory = "eth_feeHistory" (U64, BlockNumberOrTag, Option<Vec<f64>>) => FeeHistory, cost 10;
    #[doc = "`eth_coinbase`"]
    EthCoinbase = "eth_coinbase" () => Address;
    #[doc = "`eth_getBalance`"]
    EthGetBalance = "eth_getBalance" (Address, Option<BlockId>) => U256;
    #[doc = "`eth_getTransactionCount`"]
    EthGetTransactionCount = "eth_getTransactionCount" (Address, Option<BlockId>) => U64;
    #[doc = "`eth_getCode`"]
    EthGetCode = "eth_getCode" (Address, Option<BlockId>) => Bytes;
    #[doc = "`eth_getStorageAt`"]
    EthGetStorageAt = "eth_getStorageAt" (Address, U256, Option<BlockId>) => B256;
    #[doc = "`eth_getProof`"]
    EthGetProof = "eth_getProof" (Address, Vec<JsonStorageKey>, Option<BlockId>) => EIP1186AccountProofResponse, cost 10;

    // eth: execution and transactions
    #[doc = "`eth_call`"]
    EthCall = "eth_call" (TransactionRequest, Option<BlockId>, Option<StateOverride>, Option<Box<BlockOverrides>>) => Bytes, cost 5;
    #[doc = "`eth_estimateGas`"]
    EthEstimateGas = "eth_estimateGas" (TransactionRequest, Option<BlockId>, Option<StateOverride>, Option<Box<BlockOverrides>>) => U64, cost 10;
    #[doc = "`eth_createAccessList`"]
    EthCreateAccessList = "eth_createAccessList" (TransactionRequest, Option<BlockId>, Option<StateOverride>) => AccessListResult, cost 10;
    #[doc = "`eth_simulateV1`"]
    EthSimulateV1 = "eth_simulateV1" (SimulatePayload, Option<BlockId>) => Vec<SimulatedBlock>, cost 10;
    #[doc = "`eth_sendRawTransaction`"]
    EthSendRawTransaction = "eth_sendRawTransaction" (Bytes,) => B256, cost 2;
    #[doc = "`eth_sendRawTransactionSync`"]
    EthSendRawTransactionSync = "eth_sendRawTransactionSync" (Bytes, Option<U64>) => TransactionReceipt, cost 2;
    #[doc = "`eth_getTransactionByHash`"]
    EthGetTransactionByHash = "eth_getTransactionByHash" (B256,) => Option<Transaction>;
    #[doc = "`eth_getRawTransactionByHash`"]
    EthGetRawTransactionByHash = "eth_getRawTransactionByHash" (B256,) => Option<Bytes>;
    #[doc = "`eth_getTransactionByBlockHashAndIndex`"]
    EthGetTransactionByBlockHashAndIndex = "eth_getTransactionByBlockHashAndIndex" (B256, Index) => Option<Transaction>;
    #[doc = "`eth_getTransactionByBlockNumberAndIndex`"]
    EthGetTransactionByBlockNumberAndIndex = "eth_getTransactionByBlockNumberAndIndex" (BlockNumberOrTag, Index) => Option<Transaction>;
    #[doc = "`eth_getTransactionReceipt`"]
    EthGetTransactionReceipt = "eth_getTransactionReceipt" (B256,) => Option<TransactionReceipt>;

    // eth: blocks, logs, and filters
    #[doc = "`eth_getBlockByNumber`"]
    EthGetBlockByNumber = "eth_getBlockByNumber" (BlockNumberOrTag, Option<bool>) => Option<Block>, cost 2;
    #[doc = "`eth_getBlockByHash`"]
    EthGetBlockByHash = "eth_getBlockByHash" (B256, Option<bool>) => Option<Block>, cost 2;
    #[doc = "`eth_getHeaderByNumber`"]
    EthGetHeaderByNumber = "eth_getHeaderByNumber" (BlockNumberOrTag,) => Option<Header>;
    #[doc = "`eth_getHeaderByHash`"]
    EthGetHeaderByHash = "eth_getHeaderByHash" (B256,) => Option<Header>;
    #[doc = "`eth_getBlockReceipts`"]
    EthGetBlockReceipts = "eth_getBlockReceipts" (BlockId,) => Option<Vec<TransactionReceipt>>, cost 3;
    #[doc = "`eth_getBlockTransactionCountByNumber`"]
    EthGetBlockTransactionCountByNumber = "eth_getBlockTransactionCountByNumber" (BlockNumberOrTag,) => Option<U64>;
    #[doc = "`eth_getBlockTransactionCountByHash`"]
    EthGetBlockTransactionCountByHash = "eth_getBlockTransactionCountByHash" (B256,) => Option<U64>;
    #[doc = "`eth_getUncleCountByBlockNumber`"]
    EthGetUncleCountByBlockNumber = "eth_getUncleCountByBlockNumber" (BlockNumberOrTag,) => Option<U64>;
    #[doc = "`eth_getUncleCountByBlockHash`"]
    EthGetUncleCountByBlockHash = "eth_getUncleCountByBlockHash" (B256,) => Option<U64>;
    #[doc = "`eth_getUncleByBlockNumberAndIndex`"]
    EthGetUncleByBlockNumberAndIndex = "eth_getUncleByBlockNumberAndIndex" (BlockNumberOrTag, Index) => Option<Block>;
    #[doc = "`eth_getUncleByBlockHashAndIndex`"]
    EthGetUncleByBlockHashAndIndex = "eth_getUncleByBlockHashAndIndex" (B256, Index) => Option<Block>;
    #[doc = "`eth_getLogs`"]
    EthGetLogs = "eth_getLogs" (Filter,) => Vec<Log>, cost 10;
    #[doc = "`eth_newFilter`"]
    EthNewFilter = "eth_newFilter" (Filter,) => U256, cost 2;
    #[doc = "`eth_newBlockFilter`"]
    EthNewBlockFilter = "eth_newBlockFilter" () => U256, cost 2;
    #[doc = "`eth_newPendingTransactionFilter`"]
    EthNewPendingTransactionFilter = "eth_newPendingTransactionFilter" (Option<bool>,) => U256, cost 2;
    #[doc = "`eth_uninstallFilter`"]
    EthUninstallFilter = "eth_uninstallFilter" (U256,) => bool;
    #[doc = "`eth_getFilterChanges`"]
    EthGetFilterChanges = "eth_getFilterChanges" (U256,) => FilterChanges, cost 2;
    #[doc = "`eth_getFilterLogs`"]
    EthGetFilterLogs = "eth_getFilterLogs" (U256,) => Vec<Log>, cost 10;

    // debug and trace
    #[doc = "`debug_getRawHeader`"]
    DebugGetRawHeader = "debug_getRawHeader" (BlockId,) => Option<Bytes>;
    #[doc = "`debug_getRawBlock`"]
    DebugGetRawBlock = "debug_getRawBlock" (BlockId,) => Option<Bytes>, cost 2;
    #[doc = "`debug_getRawReceipts`"]
    DebugGetRawReceipts = "debug_getRawReceipts" (BlockId,) => Option<Vec<Bytes>>, cost 2;
    #[doc = "`debug_getRawTransaction`"]
    DebugGetRawTransaction = "debug_getRawTransaction" (B256,) => Option<Bytes>;
    #[doc = "`debug_traceTransaction`"]
    DebugTraceTransaction = "debug_traceTransaction" (B256, Option<GethDebugTracingOptions>) => GethTrace, cost 20;
    #[doc = "`debug_traceBlockByNumber`"]
    DebugTraceBlockByNumber = "debug_traceBlockByNumber" (BlockNumberOrTag, Option<GethDebugTracingOptions>) => Vec<TraceResult>, cost 50;
    #[doc = "`debug_traceBlockByHash`"]
    DebugTraceBlockByHash = "debug_traceBlockByHash" (B256, Option<GethDebugTracingOptions>) => Vec<TraceResult>, cost 50;
    #[doc = "`debug_traceCall`"]
    DebugTraceCall = "debug_traceCall" (TransactionRequest, Option<BlockId>, Option<GethDebugTracingCallOptions>) => GethTrace, cost 20;
    #[doc = "`trace_block`"]
    TraceBlock = "trace_block" (BlockId,) => Option<Vec<LocalizedTransactionTrace>>, cost 50;
    #[doc = "`trace_transaction`"]
    TraceTransaction = "trace_transaction" (B256,) => Option<Vec<LocalizedTransactionTrace>>, cost 20;
    #[doc = "`trace_filter`"]
    TraceFilter = "trace_filter" (AlloyTraceFilter,) => Vec<LocalizedTransactionTrace>, cost 100;
}

/// Looks up the default rate-limit weight for a built-in method name, or `None` if unknown.
pub(crate) fn builtin_weight(method: &str) -> Option<u32> {
    ALL.iter()
        .find_map(|&(name, cost)| (name == method).then_some(cost))
}

/// Finds a built-in method name matching `name` case-insensitively.
pub(crate) fn find_builtin_ci(name: &str) -> Option<&'static str> {
    ALL.iter()
        .find_map(|&(known, _)| known.eq_ignore_ascii_case(name).then_some(known))
}

/// Returns whether `name` is a reserved WebSocket subscription lifecycle method.
pub(crate) fn is_reserved_ws(name: &str) -> bool {
    RESERVED_WS_METHODS
        .iter()
        .any(|known| known.eq_ignore_ascii_case(name))
}
