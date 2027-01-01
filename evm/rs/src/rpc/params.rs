//! Positional JSON-RPC parameter parsing with automatic trailing-optional padding.

use crate::rpc::error::{cut, RpcError, RpcResult};
use alloy_eips::eip4844::BYTES_PER_BLOB;
use serde::de::{value::SeqDeserializer, DeserializeOwned};
use serde_json::Value;

static NULL: Value = Value::Null;

/// Alloy can reserve a full blob per entry before checking lengths. Require enough input
/// to cover that allocation before decoding a transaction, including in typed overrides.
pub(super) fn check_blobs(transaction: &Value) -> RpcResult<()> {
    let Some(blobs) = transaction["blobs"].as_array() else {
        return Ok(());
    };
    for blob in blobs {
        match blob {
            Value::String(hex) if hex.len() >= 2 * BYTES_PER_BLOB => {}
            Value::Array(bytes) if bytes.len() == BYTES_PER_BLOB => {}
            _ => return Err(RpcError::invalid_params("invalid blob length")),
        }
    }
    Ok(())
}

/// Decodes a JSON-RPC `params` field into a typed Rust value.
///
/// Implemented for:
/// - `()` (accepts omitted/`null` or empty `[]`)
/// - Positional tuples `(A,)` through `(A, B, C, D, E, F)` (pads omitted trailing `Option<T>`
///   elements with `null` and rejects excess or non-array arguments with `-32602`)
/// - [`serde_json::Value`] as a raw escape hatch for arbitrary JSON parameter shapes
///
/// [`RpcConfig::max_inflight_bytes`](crate::RpcConfig::max_inflight_bytes) counts the JSON values, not
/// what is made from them. So a type of your own should not take much more than the values do, which
/// is about 640 bytes for an object, and 144 for an element of a list.
pub trait RpcParams: Sized + Send + 'static {
    /// Parses `params` into `Self`, returning JSON-RPC `-32602` (`Invalid params`) on mismatch.
    fn parse(params: &Value) -> RpcResult<Self>;
}

fn positional<T: DeserializeOwned>(params: &Value, arity: usize) -> RpcResult<T> {
    let items: &[Value] = match params {
        Value::Null => &[],
        Value::Array(items) => items,
        Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Object(_) => {
            return Err(RpcError::invalid_params("non-array args"));
        }
    };
    if items.len() > arity {
        return Err(RpcError::invalid_params(format!(
            "too many arguments, want at most {arity}"
        )));
    }
    let padded = items
        .iter()
        .chain(std::iter::repeat_n(&NULL, arity - items.len()));
    T::deserialize(SeqDeserializer::<_, serde_json::Error>::new(padded))
        .map_err(|err| RpcError::invalid_params(cut(format_args!("invalid argument: {err}"))))
}

impl RpcParams for () {
    fn parse(params: &Value) -> RpcResult<Self> {
        none(params)
    }
}

impl RpcParams for Value {
    fn parse(params: &Value) -> RpcResult<Self> {
        Ok(params.clone())
    }
}

macro_rules! impl_tuple_params {
    ($($arity:literal: $($T:ident)+;)+) => {
        $(
            impl<$($T: DeserializeOwned + Send + 'static),+> RpcParams for ($($T,)+) {
                fn parse(params: &Value) -> RpcResult<Self> {
                    positional(params, $arity)
                }
            }
        )+
    };
}

impl_tuple_params! {
    1: A;
    2: A B;
    3: A B C;
    4: A B C D;
    5: A B C D E;
    6: A B C D E F;
}

/// Parses `params` into tuple `T` of length `arity`, padding omitted trailing parameters with `null`.
pub(crate) fn parse<T: DeserializeOwned>(params: Value, arity: usize) -> RpcResult<T> {
    positional(&params, arity)
}

/// Parses a single positional parameter.
pub(crate) fn one<T: DeserializeOwned>(params: Value) -> RpcResult<T> {
    positional::<(T,)>(&params, 1).map(|(value,)| value)
}

/// Verifies that no positional parameters were supplied.
pub(crate) fn none(params: &Value) -> RpcResult<()> {
    if params.is_null() || params.as_array().is_some_and(Vec::is_empty) {
        return Ok(());
    }
    Err(RpcError::invalid_params(
        "too many arguments, want at most 0",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rpc_params_handles_nullary_tuples_and_trailing_optionals() {
        <() as RpcParams>::parse(&Value::Null).unwrap();
        <() as RpcParams>::parse(&json!([])).unwrap();
        assert_eq!(
            <() as RpcParams>::parse(&json!([1])).unwrap_err().code,
            -32602
        );

        let (a, b) = <(u64, Option<u64>) as RpcParams>::parse(&json!([7])).unwrap();
        assert_eq!((a, b), (7, None));
        let (a, b) = <(u64, Option<u64>) as RpcParams>::parse(&json!([7, 9])).unwrap();
        assert_eq!((a, b), (7, Some(9)));
        assert_eq!(
            <(u64, Option<u64>) as RpcParams>::parse(&json!([7, 9, 10]))
                .unwrap_err()
                .code,
            -32602
        );
        assert_eq!(
            <(u64,) as RpcParams>::parse(&json!({"a": 1}))
                .unwrap_err()
                .code,
            -32602
        );

        let raw = Value::parse(&json!({"custom": true})).unwrap();
        assert_eq!(raw["custom"], true);
    }
}
