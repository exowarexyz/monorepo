//! JSON-RPC 2.0 and Geth-compatible error codes and bounded revert formatting.
//!
//! | Code | Meaning |
//! | --- | --- |
//! | `-32700` | parse error |
//! | `-32600` | invalid request |
//! | `-32601` | method not found or not supported |
//! | `-32602` | invalid params |
//! | `-32603` | internal error (message is always `"internal error"`; cause is only logged) |
//! | `-32000` | generic server / state / txpool error |
//! | `-32005` | limit exceeded (rate limit, response/range caps, server busy) |
//! | `3` | execution reverted, with raw revert bytes in `data` |
//! | `4` | EIP-7966: transaction admitted but not included before timeout |
//! | `4444` | the block is before the first available one |

use crate::{
    execution::{simpool::PoolError, ExecutionError},
    reader::ReadError,
    rpc::metrics::Limit,
};
use alloy_primitives::{Bytes, U256};
use serde::Serialize;
use serde_json::Value;
use std::fmt::{self, Write as _};

/// JSON-RPC parse error (`-32700`).
pub const PARSE_ERROR: i64 = -32_700;
/// JSON-RPC invalid request (`-32600`).
pub const INVALID_REQUEST: i64 = -32_600;
/// JSON-RPC method not found / unsupported (`-32601`).
pub const METHOD_NOT_FOUND: i64 = -32_601;
/// JSON-RPC invalid params (`-32602`).
pub const INVALID_PARAMS: i64 = -32_602;
/// JSON-RPC internal error (`-32603`).
pub const INTERNAL_ERROR: i64 = -32_603;
/// Geth generic server/state error (`-32000`).
pub const SERVER_ERROR: i64 = -32_000;
/// Geth/EIP-1474 limit exceeded (`-32005`).
pub const LIMIT_EXCEEDED: i64 = -32_005;
/// Geth execution reverted (`3`).
pub const EXECUTION_REVERTED: i64 = 3;
/// EIP-7966 `eth_sendRawTransactionSync` timeout (`4`).
pub const SYNC_TIMEOUT: i64 = 4;
/// Geth pruned history unavailable (`4444`).
pub const PRUNED_HISTORY: i64 = 4_444;

/// Minimum serialized JSON bytes of a revert error response (`id` + framing + `"0x"` + hex).
pub(crate) const REVERT_RESPONSE_OVERHEAD: usize = 85;

/// Longest text of an error about parameters, which can repeat them.
const MAX_TEXT: usize = 1_000;

/// The first [`MAX_TEXT`] bytes of `text`. Never holds more of it.
pub(crate) fn cut(text: impl fmt::Display) -> String {
    struct Start(String);

    impl fmt::Write for Start {
        fn write_str(&mut self, part: &str) -> fmt::Result {
            let end = part.floor_char_boundary(MAX_TEXT - self.0.len());
            self.0.push_str(&part[..end]);
            if end < part.len() {
                return Err(fmt::Error);
            }
            Ok(())
        }
    }

    let mut start = Start(String::new());
    if write!(start, "{text}").is_err() {
        start.0.push_str("...");
    }
    start.0
}

const ERROR_STRING_SELECTOR: [u8; 4] = [0x08, 0xc3, 0x79, 0xa0];

/// Decodes a Solidity revert reason without hex-encoding the raw revert payload.
pub(crate) fn revert_message(output: &Bytes) -> String {
    if output.is_empty() {
        return "execution reverted".to_owned();
    }
    match alloy_sol_types::decode_revert_reason(output) {
        Some(reason) => {
            let reason = reason.strip_prefix("revert: ").unwrap_or(&reason);
            if reason.is_empty() {
                "execution reverted".to_owned()
            } else {
                format!("execution reverted: {reason}")
            }
        }
        None => "execution reverted".to_owned(),
    }
}

/// Lower bound on the decoded revert reason string length before decoding.
pub(crate) fn revert_reason_min_bytes(output: &[u8]) -> usize {
    if let Some(len) = abi_error_string_len(output) {
        return len;
    }
    if std::str::from_utf8(output).is_ok() {
        output.len()
    } else {
        0
    }
}

fn abi_error_string_len(output: &[u8]) -> Option<usize> {
    if output.get(..4) != Some(&ERROR_STRING_SELECTOR) {
        return None;
    }
    let offset = usize::try_from(U256::from_be_slice(output.get(4..36)?)).ok()?;
    let len_start = 4usize.checked_add(offset)?;
    let len_end = len_start.checked_add(32)?;
    let len = usize::try_from(U256::from_be_slice(output.get(len_start..len_end)?)).ok()?;
    let data_end = len_end.checked_add(len)?;
    (data_end <= output.len()).then_some(len)
}

/// What an error is due to.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Cause {
    /// What the client asked for, such as wrong parameters, an unknown block, or a call that reverts.
    Request,
    /// The server failed, or took too long.
    Server,
    Limit(Limit),
}

/// JSON-RPC error object.
#[derive(Debug, thiserror::Error)]
#[error("{code}: {message}")]
pub struct RpcError {
    /// JSON-RPC numeric error code.
    pub code: i64,
    /// Client-visible error message.
    pub message: String,
    /// Optional structured JSON error data.
    pub data: Option<Value>,
    /// Boxed to keep the error small, since every handler returns one by value.
    raw_data: Option<Box<Bytes>>,
    /// Server-side diagnostic detail (logged, never serialized to the client).
    pub detail: Option<String>,
    cause: Cause,
}

struct HexBytes<'a>(&'a [u8]);

impl std::fmt::Display for HexBytes<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("0x")?;
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

struct HexData<'a>(&'a [u8]);

impl Serialize for HexData<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&HexBytes(self.0))
    }
}

impl Serialize for RpcError {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct as _;
        let has_data = self.data.is_some() || self.raw_data.is_some();
        let mut state = serializer.serialize_struct("RpcError", if has_data { 3 } else { 2 })?;
        state.serialize_field("code", &self.code)?;
        state.serialize_field("message", &self.message)?;
        if let Some(data) = &self.data {
            state.serialize_field("data", data)?;
        } else if let Some(raw) = &self.raw_data {
            state.serialize_field("data", &HexData(raw))?;
        }
        state.end()
    }
}

impl RpcError {
    /// Constructs an error with `code` and `message`. One with [`INTERNAL_ERROR`] is a failure of the
    /// server, which the metrics count.
    pub fn new(code: i64, message: impl Into<String>) -> Self {
        let cause = if code == INTERNAL_ERROR {
            Cause::Server
        } else {
            Cause::Request
        };
        Self {
            code,
            message: message.into(),
            data: None,
            raw_data: None,
            detail: None,
            cause,
        }
    }

    pub(crate) const fn cause(&self) -> Cause {
        self.cause
    }

    #[must_use]
    pub(crate) const fn with_cause(mut self, cause: Cause) -> Self {
        self.cause = cause;
        self
    }

    /// Attaches internal diagnostic detail for server logs. This makes a generic server error
    /// (`-32000`) a failure of the server.
    #[must_use]
    pub fn with_detail(mut self, detail: impl std::fmt::Display) -> Self {
        self.detail = Some(detail.to_string());
        if self.code == SERVER_ERROR {
            self.cause = Cause::Server;
        }
        self
    }

    /// Attaches structured JSON `data`.
    #[must_use]
    pub fn with_data(mut self, data: Value) -> Self {
        self.data = Some(data);
        self
    }

    /// `-32602` invalid params. A long message is cut after 1,000 bytes.
    pub fn invalid_params(message: impl Into<String>) -> Self {
        Self::new(INVALID_PARAMS, cut(message.into()))
    }

    /// `-32603` internal error with server-side detail.
    pub fn internal(detail: impl std::fmt::Display) -> Self {
        Self::new(INTERNAL_ERROR, "internal error").with_detail(detail)
    }

    /// `-32000` generic server error.
    pub fn server(message: impl Into<String>) -> Self {
        Self::new(SERVER_ERROR, message)
    }

    /// `-32005` limit exceeded.
    pub fn limit(message: impl Into<String>) -> Self {
        Self::new(LIMIT_EXCEEDED, message)
    }

    /// The error of a request that `limit` refuses.
    pub(crate) fn refused(limit: Limit, message: impl Into<String>) -> Self {
        Self::limit(message).with_cause(Cause::Limit(limit))
    }

    /// `-32601` method not found.
    pub fn method_not_found(method: &str) -> Self {
        Self::new(
            METHOD_NOT_FOUND,
            format!("the method {method} does not exist/is not available"),
        )
    }

    /// `-32601` unsupported method with explanation.
    pub fn unsupported(method: &str, why: &str) -> Self {
        Self::new(
            METHOD_NOT_FOUND,
            format!("the method {method} is not supported: {why}"),
        )
    }

    /// Code `3` execution reverted with streamed hex data.
    pub fn reverted(output: &Bytes) -> Self {
        Self {
            code: EXECUTION_REVERTED,
            message: revert_message(output),
            data: None,
            raw_data: Some(Box::new(output.clone())),
            detail: None,
            cause: Cause::Request,
        }
    }

    /// `-32000` request timed out.
    pub fn timed_out() -> Self {
        Self::server("request timed out").with_cause(Cause::Server)
    }
}

impl From<ReadError> for RpcError {
    fn from(err: ReadError) -> Self {
        let refused = |limit| Self::refused(limit, err.to_string());
        match err {
            ReadError::NotAvailable { .. } => Self::server(err.to_string()),
            ReadError::BeforeFirst { .. } => Self::new(PRUNED_HISTORY, err.to_string()),
            ReadError::TooManyResults { .. } => refused(Limit::LogResults),
            ReadError::TooManyBytes { .. } => refused(Limit::ResponseBytes),
            ReadError::QueryTooBroad { .. } => refused(Limit::LogCandidates),
            ReadError::InFlight { .. } => refused(Limit::LogMemory),
            ReadError::Store(err)
                if err.rpc_code() == Some(exoware_sdk::ErrorCode::DeadlineExceeded) =>
            {
                Self::timed_out()
            }
            ReadError::ChainMismatch { .. }
            | ReadError::VersionMismatch { .. }
            | ReadError::MissingCode(_)
            | ReadError::Malformed(_)
            | ReadError::Store(_)
            | ReadError::Transport(_) => Self::internal(err),
        }
    }
}

impl From<PoolError> for RpcError {
    fn from(err: PoolError) -> Self {
        match err {
            PoolError::Busy => Self::refused(Limit::Simulations, err.to_string()),
            PoolError::Closed => Self::server(err.to_string()),
        }
    }
}

impl From<ExecutionError> for RpcError {
    fn from(err: ExecutionError) -> Self {
        match err {
            ExecutionError::InvalidParams(msg) => Self::invalid_params(msg),
            ExecutionError::InvalidTransaction(msg) | ExecutionError::Execution(msg) => {
                Self::server(msg)
            }
            ExecutionError::Reverted(output) => Self::reverted(&output),
            ExecutionError::Read(err) => err.into(),
            ExecutionError::Pool(err) => err.into(),
            ExecutionError::TimedOut => Self::timed_out(),
            ExecutionError::UnsupportedSpec(msg) | ExecutionError::Internal(msg) => {
                Self::internal(msg)
            }
        }
    }
}

/// Alias for JSON-RPC handler results.
pub type RpcResult<T> = Result<T, RpcError>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::limits::Exhausted;
    use alloy_sol_types::{Revert, SolError as _};

    #[test]
    fn revert_message_decodes_solidity_error_string() {
        let encoded = Bytes::from(Revert::from("insufficient balance").abi_encode());
        assert_eq!(
            revert_message(&encoded),
            "execution reverted: insufficient balance"
        );
        assert_eq!(
            revert_reason_min_bytes(&encoded),
            "insufficient balance".len()
        );
        assert_eq!(revert_message(&Bytes::new()), "execution reverted");
    }

    #[test]
    fn rpc_error_maps_read_and_execution_errors_to_standard_codes() {
        assert_eq!(
            RpcError::from(ReadError::TooManyResults { max: 10_000 }).code,
            LIMIT_EXCEEDED
        );
        assert_eq!(
            RpcError::from(ReadError::NotAvailable {
                block: 5,
                published: Some(4)
            })
            .code,
            SERVER_ERROR
        );
        assert_eq!(
            RpcError::from(ExecutionError::InvalidParams("bad".into())).code,
            INVALID_PARAMS
        );
        assert_eq!(
            RpcError::from(ExecutionError::Reverted(Bytes::new())).code,
            EXECUTION_REVERTED
        );
    }

    /// Metrics count an error by its cause, which its code does not always tell.
    #[test]
    fn errors_know_their_cause() {
        let refused = |err: RpcError| match err.cause() {
            Cause::Limit(limit) => limit,
            cause => panic!("{err} is due to {cause:?}"),
        };
        let busy = ReadError::InFlight { max: 1 };
        assert!(matches!(refused(busy.into()), Limit::LogMemory));
        let broad = ReadError::QueryTooBroad { max: 1 };
        assert!(matches!(refused(broad.into()), Limit::LogCandidates));
        for cause in [Exhausted::Client, Exhausted::Node] {
            assert!(matches!(refused(cause.into()), Limit::InFlightBytes));
        }

        let late = RpcError::from(ExecutionError::TimedOut);
        let unknown = RpcError::from(ReadError::NotAvailable {
            block: 5,
            published: None,
        });
        assert_eq!(late.code, unknown.code);
        assert!(matches!(late.cause(), Cause::Server));
        assert!(matches!(unknown.cause(), Cause::Request));
        let before = RpcError::from(ReadError::BeforeFirst { block: 5, first: 6 });
        assert!(matches!(before.cause(), Cause::Request));
        let reverted = RpcError::reverted(&Bytes::new());
        assert!(matches!(reverted.cause(), Cause::Request));
        let detailed = RpcError::server("unavailable").with_detail("why");
        assert!(matches!(detailed.cause(), Cause::Server));
        let internal = RpcError::new(INTERNAL_ERROR, "it broke");
        assert!(matches!(internal.cause(), Cause::Server));
        let wrong = RpcError::invalid_params("too many").with_detail("why");
        assert!(matches!(wrong.cause(), Cause::Request));
    }
}
