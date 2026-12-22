//! Positional JSON-RPC parameter parsing with omitted trailing optionals.

use crate::rpc::error::{RpcError, RpcResult};
use serde::de::DeserializeOwned;
use serde_json::Value;

/// Parses `params` into tuple `T` of length `arity`, padding omitted trailing parameters with `null`.
pub(crate) fn parse<T: DeserializeOwned>(params: Value, arity: usize) -> RpcResult<T> {
    let mut items = match params {
        Value::Null => Vec::new(),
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
    items.resize(arity, Value::Null);
    serde_json::from_value(Value::Array(items))
        .map_err(|err| RpcError::invalid_params(format!("invalid argument: {err}")))
}

/// Parses a single positional parameter.
pub(crate) fn one<T: DeserializeOwned>(params: Value) -> RpcResult<T> {
    parse::<(T,)>(params, 1).map(|(value,)| value)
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
