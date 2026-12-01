//! Parse protobuf retention messages into `retention` domain types.
//!
//! Conversion is authoritative: it rejects a zero `keep_latest` count. The
//! `buf.validate` annotations on the proto are documentation.

use crate::{
    log::retention::v1::{
        retention_policy, RetentionGreaterThan, RetentionGreaterThanOrEqual, RetentionKeepLatest,
        RetentionPolicy as ProtoRetentionPolicy, SetRetentionRequestView,
    },
    retention::RetentionPolicy,
};
use buffa::MessageView;
use std::num::NonZeroU64;

pub fn to_domain_retention_policy(p: &ProtoRetentionPolicy) -> Result<RetentionPolicy, String> {
    let Some(kind) = p.kind.as_ref() else {
        return Err("retention policy kind is required".to_string());
    };
    let policy = match kind {
        retention_policy::Kind::KeepLatest(k) => RetentionPolicy::KeepLatest {
            count: NonZeroU64::new(k.count).ok_or("keep_latest count must be > 0")?,
        },
        retention_policy::Kind::GreaterThan(g) => RetentionPolicy::GreaterThan {
            threshold: g.threshold,
        },
        retention_policy::Kind::GreaterThanOrEqual(g) => RetentionPolicy::GreaterThanOrEqual {
            threshold: g.threshold,
        },
        retention_policy::Kind::DropAll(_) => RetentionPolicy::DropAll,
    };
    Ok(policy)
}

pub fn to_proto_retention_policy(policy: &RetentionPolicy) -> ProtoRetentionPolicy {
    let kind = match policy {
        RetentionPolicy::KeepLatest { count } => {
            retention_policy::Kind::KeepLatest(Box::new(RetentionKeepLatest {
                count: count.get(),
                ..Default::default()
            }))
        }
        RetentionPolicy::GreaterThan { threshold } => {
            retention_policy::Kind::GreaterThan(Box::new(RetentionGreaterThan {
                threshold: *threshold,
                ..Default::default()
            }))
        }
        RetentionPolicy::GreaterThanOrEqual { threshold } => {
            retention_policy::Kind::GreaterThanOrEqual(Box::new(RetentionGreaterThanOrEqual {
                threshold: *threshold,
                ..Default::default()
            }))
        }
        RetentionPolicy::DropAll => retention_policy::Kind::DropAll(Box::default()),
    };
    ProtoRetentionPolicy {
        kind: Some(kind),
        ..Default::default()
    }
}

/// Parses a `SetRetention` RPC request and validates a present policy. An absent
/// `policy` clears the rule and maps to `Ok(None)`.
pub fn parse_set_retention_request_view(
    req: &SetRetentionRequestView<'_>,
) -> Result<Option<RetentionPolicy>, String> {
    let Some(policy_view) = req.policy.as_option() else {
        return Ok(None);
    };
    let policy = policy_view
        .to_owned_message()
        .map_err(|error| error.to_string())?;
    Ok(Some(to_domain_retention_policy(&policy)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use buffa::Message as _;

    #[test]
    fn owned_proto_round_trips_to_domain() {
        for expected in [
            RetentionPolicy::KeepLatest {
                count: NonZeroU64::new(3).unwrap(),
            },
            RetentionPolicy::GreaterThan { threshold: 9 },
            RetentionPolicy::GreaterThanOrEqual { threshold: 4 },
            RetentionPolicy::DropAll,
        ] {
            let proto = to_proto_retention_policy(&expected);
            let actual = to_domain_retention_policy(&proto).expect("from proto");
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn set_retention_view_with_policy_parses() {
        let request = crate::log::retention::v1::SetRetentionRequest {
            policy: Some(to_proto_retention_policy(&RetentionPolicy::KeepLatest {
                count: NonZeroU64::new(2).unwrap(),
            }))
            .into(),
            ..Default::default()
        };
        let bytes = request.encode_to_vec();
        let view = SetRetentionRequestView::decode_view(&bytes).expect("decode view");

        let parsed = parse_set_retention_request_view(&view).expect("parse");
        assert_eq!(
            parsed,
            Some(RetentionPolicy::KeepLatest {
                count: NonZeroU64::new(2).unwrap(),
            })
        );
    }

    #[test]
    fn zero_keep_latest_count_is_rejected() {
        let proto = ProtoRetentionPolicy {
            kind: Some(retention_policy::Kind::KeepLatest(Box::new(
                RetentionKeepLatest {
                    count: 0,
                    ..Default::default()
                },
            ))),
            ..Default::default()
        };
        let err = to_domain_retention_policy(&proto).expect_err("count 0 rejected");
        assert!(err.contains("keep_latest count must be > 0"), "{err}");
    }

    /// A policy with a zero `keep_latest` count fails to parse.
    #[test]
    fn set_retention_view_rejects_invalid_policy() {
        let request = crate::log::retention::v1::SetRetentionRequest {
            policy: Some(ProtoRetentionPolicy {
                kind: Some(retention_policy::Kind::KeepLatest(Box::new(
                    RetentionKeepLatest {
                        count: 0,
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            })
            .into(),
            ..Default::default()
        };
        let bytes = request.encode_to_vec();
        let view = SetRetentionRequestView::decode_view(&bytes).expect("decode view");

        let err = parse_set_retention_request_view(&view).expect_err("invalid policy");

        assert!(err.contains("keep_latest count must be > 0"));
    }

    #[test]
    fn set_retention_view_absent_policy_clears() {
        let request = crate::log::retention::v1::SetRetentionRequest::default();
        let bytes = request.encode_to_vec();
        let view = SetRetentionRequestView::decode_view(&bytes).expect("decode view");

        let parsed = parse_set_retention_request_view(&view).expect("parse");
        assert_eq!(parsed, None);
    }
}
