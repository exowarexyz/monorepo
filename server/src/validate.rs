//! Runtime enforcement of `buf.validate` proto annotations.
//!
//! Each function validates one request message type and returns a structured
//! `ConnectError` (INVALID_ARGUMENT with `BadRequest` + `ErrorInfo` details) on
//! the first constraint violation.

use connectrpc::ConnectError;
use exoware_proto::{
    google::rpc::{bad_request::FieldViolation, BadRequest, ErrorInfo},
    parse_range_mode, with_bad_request_detail, with_error_info_detail, RangeMode, RangeModeError,
};
use exoware_sdk as exoware_proto;
use exoware_sdk::{
    keys::{validate_key_size, MAX_KEY_LEN},
    limits::{
        PutTooLarge, INGEST_ERROR_DOMAIN, MAX_PUT_ENTRIES, MAX_RANGE_MANY_RANGES,
        MAX_REDUCE_MANY_PARAMS, MAX_REDUCE_MANY_RANGES, MAX_VALUE_LEN, PUT_TOO_LARGE_REASON,
    },
};

/// Limits enforced before ingest requests reach the backend.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IngestLimits {
    /// Maximum number of entries in one atomic Put.
    pub max_entries: usize,
    /// Maximum accepted size, in bytes, for each value field.
    pub max_value_len: usize,
}

impl Default for IngestLimits {
    fn default() -> Self {
        Self {
            max_entries: MAX_PUT_ENTRIES,
            max_value_len: MAX_VALUE_LEN,
        }
    }
}

fn field_error(
    domain: &str,
    field: impl Into<String>,
    description: impl Into<String>,
    reason: &str,
    message: impl Into<String>,
    metadata: impl IntoIterator<Item = (String, String)>,
) -> ConnectError {
    let description = description.into();
    let err = with_bad_request_detail(
        ConnectError::invalid_argument(message),
        BadRequest {
            field_violations: vec![FieldViolation {
                field: field.into(),
                description: description.clone(),
                ..Default::default()
            }],
            ..Default::default()
        },
    );
    with_error_info_detail(
        err,
        ErrorInfo {
            reason: reason.to_string(),
            domain: domain.to_string(),
            metadata: metadata
                .into_iter()
                .chain(std::iter::once(("description".to_string(), description)))
                .collect(),
            ..Default::default()
        },
    )
}

/// Preserve the Put size rejection contract for backend admission failures.
pub fn put_too_large_error(error: PutTooLarge) -> ConnectError {
    field_error(
        INGEST_ERROR_DOMAIN,
        "kvs",
        error.to_string(),
        PUT_TOO_LARGE_REASON,
        "put request exceeds size limits",
        [
            ("entries".to_string(), error.entries.to_string()),
            ("max_entries".to_string(), error.max_entries.to_string()),
        ],
    )
}

fn validate_key_field(
    domain: &str,
    field: impl FnOnce() -> String,
    key: &[u8],
) -> Result<(), ConnectError> {
    validate_key_size(key.len()).map_err(|e| {
        let field = field();
        field_error(
            domain,
            &field,
            e.to_string(),
            "INVALID_KEY_LENGTH",
            format!("{field} key length is outside store limits"),
            [("max_key_len".to_string(), MAX_KEY_LEN.to_string())],
        )
    })
}

fn validate_value_field(
    domain: &str,
    field: impl FnOnce() -> String,
    value: &[u8],
    limits: IngestLimits,
) -> Result<(), ConnectError> {
    if value.len() > limits.max_value_len {
        let field = field();
        return Err(field_error(
            domain,
            &field,
            format!(
                "value length {} exceeds maximum {}",
                value.len(),
                limits.max_value_len
            ),
            "INVALID_VALUE_LENGTH",
            format!("{field} value length is outside store limits"),
            [(
                "max_value_len".to_string(),
                limits.max_value_len.to_string(),
            )],
        ));
    }
    Ok(())
}

// -- ingest --

/// Generated-path oracle for differential tests. Keep request handling on the fused parser.
#[cfg(test)]
pub(crate) fn validate_put_request(
    request: &exoware_proto::log::ingest::v1::PutRequestView<'_>,
    limits: IngestLimits,
) -> Result<(), ConnectError> {
    validate_put_count(request.kvs.len(), limits)?;
    for (index, kv) in request.kvs.iter().enumerate() {
        validate_put_entry(index, kv.key, kv.value, limits)?;
    }
    Ok(())
}

pub fn validate_put_count(count: usize, limits: IngestLimits) -> Result<(), ConnectError> {
    if count == 0 {
        return Err(field_error(
            INGEST_ERROR_DOMAIN,
            "kvs",
            "at least one key-value pair is required",
            "INVALID_BATCH",
            "put request must contain at least one key-value pair",
            [],
        ));
    }
    if count > limits.max_entries {
        return Err(put_too_large_error(PutTooLarge {
            entries: count,
            max_entries: limits.max_entries,
        }));
    }
    Ok(())
}

pub fn validate_put_entry(
    index: usize,
    key: &[u8],
    value: &[u8],
    limits: IngestLimits,
) -> Result<(), ConnectError> {
    validate_key_field(INGEST_ERROR_DOMAIN, || format!("kvs[{index}].key"), key)?;
    validate_value_field(
        INGEST_ERROR_DOMAIN,
        || format!("kvs[{index}].value"),
        value,
        limits,
    )
}

// -- query --

pub fn validate_get_request(
    request: &exoware_proto::store::query::v1::GetRequestView<'_>,
) -> Result<(), ConnectError> {
    // buf.validate: bytes.max_len = 254
    validate_key_field("store.query", || "key".to_string(), request.key)
}

/// Validate a Range request and return its range mode.
pub fn validate_range_request(
    request: &exoware_proto::store::query::v1::RangeRequestView<'_>,
) -> Result<RangeMode, ConnectError> {
    // buf.validate: bytes.max_len = 254
    validate_key_field("store.query", || "start".to_string(), request.start)?;
    validate_key_field("store.query", || "end".to_string(), request.end)?;
    // buf.validate: uint32.gt = 0
    if request.batch_size == 0 {
        return Err(field_error(
            "store.query",
            "batch_size",
            "batch_size must be greater than 0",
            "INVALID_BATCH_SIZE",
            "range batch_size must be positive",
            [],
        ));
    }
    // buf.validate: enum.defined_only = true
    validate_traversal_mode(|| "mode".to_string(), request.mode)
}

/// Parse a traversal mode. The error for an unknown value names `field`.
fn validate_traversal_mode(
    field: impl FnOnce() -> String,
    mode: buffa::EnumValue<exoware_proto::query::TraversalMode>,
) -> Result<RangeMode, ConnectError> {
    parse_range_mode(mode).map_err(|RangeModeError::UnknownWireValue(v)| {
        field_error(
            "store.query",
            field(),
            format!("unknown TraversalMode enum value {v}"),
            "INVALID_TRAVERSAL_MODE",
            "range mode must be TRAVERSAL_MODE_FORWARD (0) or TRAVERSAL_MODE_REVERSE (1)",
            [],
        )
    })
}

/// Validate GetMany keys and batch size before opening a backend snapshot.
pub fn validate_get_many_request(
    request: &exoware_proto::store::query::v1::GetManyRequestView<'_>,
) -> Result<(), ConnectError> {
    if request.keys.is_empty() {
        return Err(field_error(
            "store.query",
            "keys",
            "at least one key is required",
            "INVALID_BATCH",
            "get_many request must contain at least one key",
            [],
        ));
    }
    for (index, key) in request.keys.iter().enumerate() {
        validate_key_field("store.query", || format!("keys[{index}]"), key)?;
    }
    if request.batch_size == 0 {
        return Err(field_error(
            "store.query",
            "batch_size",
            "batch_size must be greater than 0",
            "INVALID_BATCH_SIZE",
            "get_many batch_size must be positive",
            [],
        ));
    }
    Ok(())
}

/// Validate RangeMany ranges and batch size before opening a backend snapshot,
/// and return each range's mode in request order.
pub fn validate_range_many_request(
    request: &exoware_proto::store::query::v1::RangeManyRequestView<'_>,
) -> Result<Vec<RangeMode>, ConnectError> {
    // buf.validate: repeated.min_items = 1, max_items = 65536
    if request.ranges.is_empty() || request.ranges.len() > MAX_RANGE_MANY_RANGES {
        return Err(field_error(
            "store.query",
            "ranges",
            format!(
                "between 1 and {MAX_RANGE_MANY_RANGES} ranges are required, got {}",
                request.ranges.len()
            ),
            "INVALID_BATCH",
            format!("range_many request must contain between 1 and {MAX_RANGE_MANY_RANGES} ranges"),
            [("max_ranges".to_string(), MAX_RANGE_MANY_RANGES.to_string())],
        ));
    }
    if request.batch_size == 0 {
        return Err(field_error(
            "store.query",
            "batch_size",
            "batch_size must be greater than 0",
            "INVALID_BATCH_SIZE",
            "range_many batch_size must be positive",
            [],
        ));
    }
    let mut modes = Vec::with_capacity(request.ranges.len());
    for (index, range) in request.ranges.iter().enumerate() {
        validate_key_field(
            "store.query",
            || format!("ranges[{index}].start"),
            range.start,
        )?;
        validate_key_field("store.query", || format!("ranges[{index}].end"), range.end)?;
        modes.push(validate_traversal_mode(
            || format!("ranges[{index}].mode"),
            range.mode,
        )?);
    }
    Ok(modes)
}

pub fn validate_reduce_request(
    request: &exoware_proto::store::query::v1::ReduceRequestView<'_>,
) -> Result<(), ConnectError> {
    // buf.validate: bytes.max_len = 254
    validate_key_field("store.query", || "start".to_string(), request.start)?;
    validate_key_field("store.query", || "end".to_string(), request.end)?;
    if request.params.reducers.is_empty() && request.params.group_by.is_empty() {
        return Err(field_error(
            "store.query",
            "params",
            "at least one reducer or group_by field is required",
            "INVALID_REDUCE_PARAMS",
            "reduce request must specify at least one reducer or group_by",
            [],
        ));
    }
    Ok(())
}

/// Validate ReduceMany params and ranges before planning or opening a backend
/// snapshot.
pub fn validate_reduce_many_request(
    request: &exoware_proto::store::query::v1::ReduceManyRequestView<'_>,
) -> Result<(), ConnectError> {
    // buf.validate: repeated.min_items = 1, max_items = 4096
    if request.params.is_empty() || request.params.len() > MAX_REDUCE_MANY_PARAMS {
        return Err(field_error(
            "store.query",
            "params",
            format!(
                "between 1 and {MAX_REDUCE_MANY_PARAMS} params are required, got {}",
                request.params.len()
            ),
            "INVALID_BATCH",
            format!(
                "reduce_many request must contain between 1 and {MAX_REDUCE_MANY_PARAMS} params"
            ),
            [("max_params".to_string(), MAX_REDUCE_MANY_PARAMS.to_string())],
        ));
    }
    // buf.validate: repeated.min_items = 1, max_items = 65536
    if request.ranges.is_empty() || request.ranges.len() > MAX_REDUCE_MANY_RANGES {
        return Err(field_error(
            "store.query",
            "ranges",
            format!(
                "between 1 and {MAX_REDUCE_MANY_RANGES} ranges are required, got {}",
                request.ranges.len()
            ),
            "INVALID_BATCH",
            format!(
                "reduce_many request must contain between 1 and {MAX_REDUCE_MANY_RANGES} ranges"
            ),
            [("max_ranges".to_string(), MAX_REDUCE_MANY_RANGES.to_string())],
        ));
    }
    for (index, params) in request.params.iter().enumerate() {
        if params.reducers.is_empty() && params.group_by.is_empty() {
            return Err(reduce_many_params_error(
                index,
                "at least one reducer or group_by field is required",
            ));
        }
    }
    for (index, range) in request.ranges.iter().enumerate() {
        validate_key_field(
            "store.query",
            || format!("ranges[{index}].start"),
            range.start,
        )?;
        validate_key_field("store.query", || format!("ranges[{index}].end"), range.end)?;
        if range.params as usize >= request.params.len() {
            return Err(field_error(
                "store.query",
                format!("ranges[{index}].params"),
                format!(
                    "params index {} is outside the {} params of the request",
                    range.params,
                    request.params.len()
                ),
                "INVALID_REDUCE_PARAMS",
                "reduce_many range must name one of the request's params",
                [],
            ));
        }
    }
    // Every params entry must be used, so the server plans nothing it will not run.
    let mut used = vec![false; request.params.len()];
    for range in request.ranges.iter() {
        used[range.params as usize] = true;
    }
    if let Some(index) = used.iter().position(|used| !used) {
        return Err(reduce_many_params_error(
            index,
            "no range uses these params",
        ));
    }
    Ok(())
}

/// An invalid `params[index]` entry of a ReduceMany request.
pub fn reduce_many_params_error(index: usize, description: impl Into<String>) -> ConnectError {
    field_error(
        "store.query",
        format!("params[{index}]"),
        description,
        "INVALID_REDUCE_PARAMS",
        "reduce params are invalid",
        [],
    )
}

pub fn reduce_params_error(description: impl Into<String>) -> ConnectError {
    field_error(
        "store.query",
        "params",
        description,
        "INVALID_REDUCE_PARAMS",
        "reduce params are invalid",
        [],
    )
}

// -- prune --

pub fn validate_prune_request(
    request: &exoware_proto::store::prune::v1::PruneRequestView<'_>,
) -> Result<(), ConnectError> {
    if request.policies.is_empty() {
        return Err(field_error(
            "store.prune",
            "policies",
            "at least one policy is required",
            "INVALID_PRUNE_REQUEST",
            "prune request must contain at least one policy",
            [],
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use buffa::view::MessageView as _;
    use bytes::Bytes;

    fn empty_put_request_bytes() -> Vec<u8> {
        Vec::new()
    }

    fn put_request_with_oversized_key() -> Vec<u8> {
        use buffa::Message;
        let req = exoware_proto::ingest::PutRequest {
            kvs: vec![exoware_proto::common::Entry {
                key: vec![0u8; 255],
                value: Bytes::from_static(&[1]),
                ..Default::default()
            }],
            ..Default::default()
        };
        req.encode_to_vec()
    }

    fn put_request_with_oversized_value() -> Vec<u8> {
        use buffa::Message;
        let req = exoware_proto::ingest::PutRequest {
            kvs: vec![exoware_proto::common::Entry {
                key: vec![0u8; 10],
                value: Bytes::from(vec![1u8; MAX_VALUE_LEN + 1]),
                ..Default::default()
            }],
            ..Default::default()
        };
        req.encode_to_vec()
    }

    fn valid_put_request_with_value_len(value_len: usize) -> Vec<u8> {
        use buffa::Message;
        let req = exoware_proto::ingest::PutRequest {
            kvs: vec![exoware_proto::common::Entry {
                key: vec![0u8; 10],
                value: Bytes::from(vec![1u8; value_len]),
                ..Default::default()
            }],
            ..Default::default()
        };
        req.encode_to_vec()
    }

    #[test]
    fn put_rejects_empty_batch() {
        let bytes = empty_put_request_bytes();
        let view =
            exoware_proto::log::ingest::v1::PutRequestView::decode_view(&bytes).expect("parse");
        let err = validate_put_request(&view, IngestLimits::default()).unwrap_err();
        assert_eq!(err.code, connectrpc::ErrorCode::InvalidArgument);
    }

    #[test]
    fn put_rejects_oversized_key() {
        let bytes = put_request_with_oversized_key();
        let view =
            exoware_proto::log::ingest::v1::PutRequestView::decode_view(&bytes).expect("parse");
        let err = validate_put_request(&view, IngestLimits::default()).unwrap_err();
        assert_eq!(err.code, connectrpc::ErrorCode::InvalidArgument);
        // Pin the wire-visible `ErrorInfo.domain`. Nothing branches on this
        // string at runtime, so a half-done package rename (emit side renamed,
        // this literal left behind, or vice versa) would otherwise pass CI
        // silently. Keep this in lockstep with the emit sites in this module.
        let decoded = exoware_proto::decode_connect_error(&err).expect("decode error details");
        assert_eq!(
            decoded.error_info.expect("error_info detail").domain,
            "log.ingest",
        );
    }

    #[test]
    fn put_rejects_oversized_value() {
        let bytes = put_request_with_oversized_value();
        let view =
            exoware_proto::log::ingest::v1::PutRequestView::decode_view(&bytes).expect("parse");
        let err = validate_put_request(&view, IngestLimits::default()).unwrap_err();
        assert_eq!(err.code, connectrpc::ErrorCode::InvalidArgument);
    }

    #[test]
    fn put_rejects_value_over_custom_limit() {
        let bytes = valid_put_request_with_value_len(5);
        let view =
            exoware_proto::log::ingest::v1::PutRequestView::decode_view(&bytes).expect("parse");
        let limits = IngestLimits {
            max_value_len: 4,
            ..IngestLimits::default()
        };
        let err = validate_put_request(&view, limits).unwrap_err();

        assert_eq!(err.code, connectrpc::ErrorCode::InvalidArgument);
    }

    #[test]
    fn put_accepts_valid_request() {
        let bytes = valid_put_request_with_value_len(1);
        let view =
            exoware_proto::log::ingest::v1::PutRequestView::decode_view(&bytes).expect("parse");
        validate_put_request(&view, IngestLimits::default()).expect("should be valid");
    }

    fn get_request_bytes(key: &[u8]) -> Vec<u8> {
        use buffa::Message;
        exoware_proto::query::GetRequest {
            key: key.to_vec(),
            ..Default::default()
        }
        .encode_to_vec()
    }

    #[test]
    fn get_rejects_oversized_key() {
        let bytes = get_request_bytes(&[0u8; 255]);
        let view =
            exoware_proto::store::query::v1::GetRequestView::decode_view(&bytes).expect("parse");
        assert!(validate_get_request(&view).is_err());
    }

    #[test]
    fn get_accepts_max_key() {
        let bytes = get_request_bytes(&[0u8; 254]);
        let view =
            exoware_proto::store::query::v1::GetRequestView::decode_view(&bytes).expect("parse");
        validate_get_request(&view).expect("should be valid");
    }

    fn range_request_bytes(
        batch_size: u32,
        mode: impl Into<buffa::EnumValue<exoware_proto::query::TraversalMode>>,
    ) -> Vec<u8> {
        use buffa::Message;
        exoware_proto::query::RangeRequest {
            start: vec![0],
            batch_size,
            mode: mode.into(),
            ..Default::default()
        }
        .encode_to_vec()
    }

    #[test]
    fn range_rejects_zero_batch_size() {
        use exoware_proto::query::TraversalMode;
        let bytes = range_request_bytes(0, TraversalMode::TRAVERSAL_MODE_FORWARD);
        let view =
            exoware_proto::store::query::v1::RangeRequestView::decode_view(&bytes).expect("parse");
        let err = validate_range_request(&view).unwrap_err();
        assert_eq!(err.code, connectrpc::ErrorCode::InvalidArgument);
    }

    #[test]
    fn range_rejects_unknown_traversal_mode() {
        let bytes = range_request_bytes(
            1,
            buffa::EnumValue::<exoware_proto::query::TraversalMode>::Unknown(99),
        );
        let view =
            exoware_proto::store::query::v1::RangeRequestView::decode_view(&bytes).expect("parse");
        let err = validate_range_request(&view).unwrap_err();
        assert_eq!(err.code, connectrpc::ErrorCode::InvalidArgument);
    }

    #[test]
    fn range_accepts_valid_request() {
        use exoware_proto::query::TraversalMode;
        let bytes = range_request_bytes(100, TraversalMode::TRAVERSAL_MODE_FORWARD);
        let view =
            exoware_proto::store::query::v1::RangeRequestView::decode_view(&bytes).expect("parse");
        assert_eq!(
            validate_range_request(&view).expect("should be valid"),
            RangeMode::Forward
        );

        let bytes = range_request_bytes(100, TraversalMode::TRAVERSAL_MODE_REVERSE);
        let view =
            exoware_proto::store::query::v1::RangeRequestView::decode_view(&bytes).expect("parse");
        assert_eq!(
            validate_range_request(&view).expect("should be valid"),
            RangeMode::Reverse
        );
    }

    fn prune_request_bytes(n_policies: usize) -> Vec<u8> {
        use buffa::Message;
        exoware_proto::prune::PruneRequest {
            policies: (0..n_policies)
                .map(|_| exoware_proto::prune::Policy::default())
                .collect(),
            ..Default::default()
        }
        .encode_to_vec()
    }

    #[test]
    fn prune_rejects_empty_policies() {
        let bytes = prune_request_bytes(0);
        let view =
            exoware_proto::store::prune::v1::PruneRequestView::decode_view(&bytes).expect("parse");
        assert!(validate_prune_request(&view).is_err());
    }

    #[test]
    fn prune_accepts_one_policy() {
        let bytes = prune_request_bytes(1);
        let view =
            exoware_proto::store::prune::v1::PruneRequestView::decode_view(&bytes).expect("parse");
        validate_prune_request(&view).expect("should be valid");
    }

    #[test]
    fn prune_shape_accepts_keep_latest_count_zero() {
        use buffa::Message;
        let bytes = exoware_proto::prune::PruneRequest {
            policies: vec![exoware_proto::prune::Policy {
                retain: Some(exoware_proto::prune::PolicyRetain {
                    kind: Some(exoware_proto::prune::policy_retain::Kind::KeepLatest(
                        Box::new(exoware_proto::prune::RetainKeepLatest {
                            count: 0,
                            ..Default::default()
                        }),
                    )),
                    ..Default::default()
                })
                .into(),
                ..Default::default()
            }],
            ..Default::default()
        }
        .encode_to_vec();
        let view =
            exoware_proto::store::prune::v1::PruneRequestView::decode_view(&bytes).expect("parse");
        validate_prune_request(&view).expect("shape should be valid");
    }

    // -- get_many --

    fn get_many_request_bytes(keys: &[&[u8]], batch_size: u32) -> Vec<u8> {
        use buffa::Message;
        exoware_proto::query::GetManyRequest {
            keys: keys.iter().map(|k| (*k).to_vec()).collect(),
            batch_size,
            ..Default::default()
        }
        .encode_to_vec()
    }

    #[test]
    fn get_many_rejects_empty_keys() {
        let bytes = get_many_request_bytes(&[], 10);
        let view = exoware_proto::store::query::v1::GetManyRequestView::decode_view(&bytes)
            .expect("parse");
        let err = validate_get_many_request(&view).unwrap_err();
        assert_eq!(err.code, connectrpc::ErrorCode::InvalidArgument);
    }

    #[test]
    fn get_many_rejects_zero_batch_size() {
        let bytes = get_many_request_bytes(&[b"a"], 0);
        let view = exoware_proto::store::query::v1::GetManyRequestView::decode_view(&bytes)
            .expect("parse");
        let err = validate_get_many_request(&view).unwrap_err();
        assert_eq!(err.code, connectrpc::ErrorCode::InvalidArgument);
    }

    #[test]
    fn get_many_rejects_oversized_key() {
        let big = vec![0u8; 255];
        let bytes = get_many_request_bytes(&[&big], 10);
        let view = exoware_proto::store::query::v1::GetManyRequestView::decode_view(&bytes)
            .expect("parse");
        let err = validate_get_many_request(&view).unwrap_err();
        assert_eq!(err.code, connectrpc::ErrorCode::InvalidArgument);
    }

    #[test]
    fn get_many_accepts_valid_request() {
        let bytes = get_many_request_bytes(&[b"a", b"b"], 10);
        let view = exoware_proto::store::query::v1::GetManyRequestView::decode_view(&bytes)
            .expect("parse");
        validate_get_many_request(&view).expect("should be valid");
    }

    // -- range_many --

    fn range_many_request_bytes(
        ranges: Vec<exoware_proto::query::RangeSpec>,
        batch_size: u32,
    ) -> Vec<u8> {
        use buffa::Message;
        exoware_proto::query::RangeManyRequest {
            ranges,
            batch_size,
            ..Default::default()
        }
        .encode_to_vec()
    }

    fn validate_range_many(bytes: &[u8]) -> Result<Vec<RangeMode>, ConnectError> {
        let view = exoware_proto::store::query::v1::RangeManyRequestView::decode_view(bytes)
            .expect("parse");
        validate_range_many_request(&view)
    }

    /// The `ErrorInfo` reason carried by a validation error.
    fn reason(error: &ConnectError) -> String {
        exoware_proto::decode_connect_error(error)
            .expect("decode error details")
            .error_info
            .expect("error_info detail")
            .reason
    }

    #[test]
    fn range_many_rejects_empty_and_over_cap_ranges() {
        let error = validate_range_many(&range_many_request_bytes(vec![], 10)).unwrap_err();
        assert_eq!(error.code, connectrpc::ErrorCode::InvalidArgument);
        assert_eq!(reason(&error), "INVALID_BATCH");

        let ranges = vec![exoware_proto::query::RangeSpec::default(); MAX_RANGE_MANY_RANGES];
        assert_eq!(
            validate_range_many(&range_many_request_bytes(ranges.clone(), 10))
                .unwrap()
                .len(),
            MAX_RANGE_MANY_RANGES
        );
        let mut over = ranges;
        over.push(Default::default());
        let error = validate_range_many(&range_many_request_bytes(over, 10)).unwrap_err();
        assert_eq!(reason(&error), "INVALID_BATCH");
    }

    #[test]
    fn range_many_rejects_bad_ranges_and_batch_size() {
        let oversized = exoware_proto::query::RangeSpec {
            end: vec![0u8; 255],
            ..Default::default()
        };
        let error = validate_range_many(&range_many_request_bytes(
            vec![Default::default(), oversized],
            10,
        ))
        .unwrap_err();
        assert_eq!(reason(&error), "INVALID_KEY_LENGTH");

        let unknown_mode = exoware_proto::query::RangeSpec {
            mode: buffa::EnumValue::<exoware_proto::query::TraversalMode>::Unknown(99),
            ..Default::default()
        };
        let error =
            validate_range_many(&range_many_request_bytes(vec![unknown_mode], 10)).unwrap_err();
        assert_eq!(reason(&error), "INVALID_TRAVERSAL_MODE");

        let error = validate_range_many(&range_many_request_bytes(vec![Default::default()], 0))
            .unwrap_err();
        assert_eq!(reason(&error), "INVALID_BATCH_SIZE");
    }

    #[test]
    fn range_many_returns_modes_in_request_order() {
        use exoware_proto::query::TraversalMode;
        let range = |mode: TraversalMode| exoware_proto::query::RangeSpec {
            mode: mode.into(),
            ..Default::default()
        };
        let modes = validate_range_many(&range_many_request_bytes(
            vec![
                range(TraversalMode::TRAVERSAL_MODE_REVERSE),
                range(TraversalMode::TRAVERSAL_MODE_FORWARD),
            ],
            1,
        ))
        .unwrap();
        assert_eq!(modes, [RangeMode::Reverse, RangeMode::Forward]);
    }

    // -- reduce_many --

    /// Reduce params that count every row.
    fn count_params() -> exoware_proto::query::ReduceParams {
        exoware_proto::query::ReduceParams {
            reducers: vec![exoware_proto::query::RangeReducerSpec {
                op: exoware_proto::query::RangeReduceOp::RANGE_REDUCE_OP_COUNT_ALL.into(),
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    /// Validates a ReduceMany request with these params and ranges.
    fn validate_reduce_many(
        params: Vec<exoware_proto::query::ReduceParams>,
        ranges: Vec<exoware_proto::query::ReduceRangeSpec>,
    ) -> Result<(), ConnectError> {
        use buffa::Message;
        let bytes = exoware_proto::query::ReduceManyRequest {
            params,
            ranges,
            ..Default::default()
        }
        .encode_to_vec();
        let view = exoware_proto::store::query::v1::ReduceManyRequestView::decode_view(&bytes)
            .expect("parse");
        validate_reduce_many_request(&view)
    }

    #[test]
    fn reduce_many_rejects_empty_and_over_cap_lists() {
        let range = exoware_proto::query::ReduceRangeSpec::default();
        let error = validate_reduce_many(vec![], vec![range]).unwrap_err();
        assert_eq!(reason(&error), "INVALID_BATCH");
        let error = validate_reduce_many(vec![count_params()], vec![]).unwrap_err();
        assert_eq!(reason(&error), "INVALID_BATCH");

        let params = vec![count_params(); MAX_REDUCE_MANY_PARAMS];
        // Every params entry must be used.
        let ranges = (0..MAX_REDUCE_MANY_RANGES)
            .map(|index| exoware_proto::query::ReduceRangeSpec {
                params: (index % MAX_REDUCE_MANY_PARAMS) as u32,
                ..Default::default()
            })
            .collect::<Vec<_>>();
        validate_reduce_many(params.clone(), ranges.clone()).expect("both caps are allowed");
        let mut over = params.clone();
        over.push(count_params());
        let error = validate_reduce_many(over, ranges.clone()).unwrap_err();
        assert_eq!(reason(&error), "INVALID_BATCH");
        let mut over = ranges;
        over.push(Default::default());
        let error = validate_reduce_many(params, over).unwrap_err();
        assert_eq!(reason(&error), "INVALID_BATCH");
    }

    #[test]
    fn reduce_many_rejects_bad_params_and_ranges() {
        let error = validate_reduce_many(
            vec![count_params(), Default::default()],
            vec![Default::default()],
        )
        .unwrap_err();
        assert_eq!(reason(&error), "INVALID_REDUCE_PARAMS");

        let outside = exoware_proto::query::ReduceRangeSpec {
            params: 1,
            ..Default::default()
        };
        let error = validate_reduce_many(vec![count_params()], vec![outside]).unwrap_err();
        assert_eq!(reason(&error), "INVALID_REDUCE_PARAMS");

        let error = validate_reduce_many(
            vec![count_params(), count_params()],
            vec![Default::default()],
        )
        .unwrap_err();
        assert_eq!(reason(&error), "INVALID_REDUCE_PARAMS");
        let violation = &exoware_proto::decode_connect_error(&error)
            .unwrap()
            .bad_request
            .unwrap()
            .field_violations[0];
        assert_eq!(violation.field, "params[1]");
        assert_eq!(violation.description, "no range uses these params");

        let oversized = exoware_proto::query::ReduceRangeSpec {
            start: vec![0u8; 255],
            ..Default::default()
        };
        let error = validate_reduce_many(vec![count_params()], vec![oversized]).unwrap_err();
        assert_eq!(reason(&error), "INVALID_KEY_LENGTH");
    }

    // -- reduce --

    fn reduce_request_bytes(n_reducers: usize) -> Vec<u8> {
        use buffa::Message;
        exoware_proto::query::ReduceRequest {
            start: vec![0],
            end: vec![0],
            params: Some(exoware_proto::query::ReduceParams {
                reducers: (0..n_reducers)
                    .map(|_| exoware_proto::query::RangeReducerSpec {
                        op: exoware_proto::query::RangeReduceOp::RANGE_REDUCE_OP_COUNT_ALL.into(),
                        ..Default::default()
                    })
                    .collect(),
                ..Default::default()
            })
            .into(),
            ..Default::default()
        }
        .encode_to_vec()
    }

    #[test]
    fn reduce_rejects_empty_params() {
        let bytes = reduce_request_bytes(0);
        let view =
            exoware_proto::store::query::v1::ReduceRequestView::decode_view(&bytes).expect("parse");
        let err = validate_reduce_request(&view).unwrap_err();
        assert_eq!(err.code, connectrpc::ErrorCode::InvalidArgument);
    }

    #[test]
    fn reduce_rejects_oversized_key() {
        use buffa::Message;
        let bytes = exoware_proto::query::ReduceRequest {
            start: vec![0u8; 255],
            end: vec![0],
            params: Some(exoware_proto::query::ReduceParams {
                reducers: vec![exoware_proto::query::RangeReducerSpec {
                    op: exoware_proto::query::RangeReduceOp::RANGE_REDUCE_OP_COUNT_ALL.into(),
                    ..Default::default()
                }],
                ..Default::default()
            })
            .into(),
            ..Default::default()
        }
        .encode_to_vec();
        let view =
            exoware_proto::store::query::v1::ReduceRequestView::decode_view(&bytes).expect("parse");
        let err = validate_reduce_request(&view).unwrap_err();
        assert_eq!(err.code, connectrpc::ErrorCode::InvalidArgument);
    }

    #[test]
    fn reduce_accepts_valid_request() {
        let bytes = reduce_request_bytes(1);
        let view =
            exoware_proto::store::query::v1::ReduceRequestView::decode_view(&bytes).expect("parse");
        validate_reduce_request(&view).expect("should be valid");
    }
}
