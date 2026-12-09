#![allow(refining_impl_trait)]

//! ConnectRPC servers.
//!
//! Each `*_stack` function mounts the services one QMDB kind supports, served
//! from that kind's [`crate::adapter`] reader. `*_operation_log_stack` mounts
//! only the operation log.

mod current_operation;
pub(crate) mod encode;
mod key_lookup;
mod key_range;
mod operation_log;

mod immutable;
mod keyless;
mod ordered;
mod unordered;

use crate::QmdbError;
use connectrpc::{ConnectError, ConnectRpcService, Limits};
use current_operation::{CurrentOperationReader, CurrentOperationServer};
use exoware_sdk::{limits::MAX_REQUEST_MESSAGE_BYTES, ClientError};
pub use immutable::immutable_operation_log_stack;
use key_lookup::{KeyLookupReader, KeyLookupServer};
use key_range::{KeyRangeReader, KeyRangeServer};
pub use keyless::keyless_operation_log_stack;
use operation_log::{OperationLogReader, OperationLogServer};
pub use ordered::{ordered_operation_log_stack, ordered_stack};
pub use unordered::{unordered_operation_log_stack, unordered_stack};

/// Maximum ConnectRPC request body and unary response size (256 MiB).
pub(super) const MAX_CONNECTRPC_BODY_BYTES: usize = MAX_REQUEST_MESSAGE_BYTES;

fn connect_limits() -> Limits {
    Limits::default()
        .with_max_request_body_size(MAX_CONNECTRPC_BODY_BYTES)
        .with_max_message_size(MAX_CONNECTRPC_BODY_BYTES)
}

/// Wrap mounted services with the shared body limits and compression.
fn stack<D: ::connectrpc::Dispatcher>(dispatcher: D) -> ConnectRpcService<D> {
    ConnectRpcService::new(dispatcher)
        .with_limits(connect_limits())
        .with_compression(exoware_sdk::connect_compression_registry())
}

fn qmdb_error_to_connect(err: QmdbError) -> ConnectError {
    match err {
        QmdbError::Client(ClientError::Rpc(rpc)) => {
            // Preserve RPC details without relaying the Store's transport metadata.
            let mut rpc = *rpc;
            rpc.set_response_headers(Default::default());
            rpc.set_trailers(Default::default());
            rpc
        }
        QmdbError::Client(client_err) => ConnectError::internal(client_err.to_string()),
        QmdbError::EmptyProofRequest
        | QmdbError::InvalidRangeLength
        | QmdbError::RangeLimitTooLarge { .. }
        | QmdbError::InvalidKeyRange { .. }
        | QmdbError::DuplicateRequestedKey { .. }
        | QmdbError::LocationOutOfBounds { .. }
        | QmdbError::InvalidRequestedLocations(_)
        | QmdbError::TipOverflow
        | QmdbError::EncodedValueTooLarge { .. }
        | QmdbError::SortableKeyTooLarge { .. } => ConnectError::invalid_argument(err.to_string()),
        QmdbError::NoPublishedWatermark { .. } | QmdbError::WatermarkTooLow { .. } => {
            ConnectError::out_of_range(err.to_string())
        }
        QmdbError::KeyNotFound { .. } | QmdbError::KeyNotActive { .. } => {
            ConnectError::not_found(err.to_string())
        }
        QmdbError::CurrentProofRequiresBatchBoundary { .. }
        | QmdbError::CurrentStateMissing { .. } => {
            ConnectError::failed_precondition(err.to_string())
        }
        QmdbError::ResponseTooLarge { bytes, max } => {
            crate::error::response_too_large_connect_error(bytes, max)
        }
        QmdbError::Stream(_) => ConnectError::unavailable(err.to_string()),
        QmdbError::ProofVerification { .. }
        | QmdbError::RangeMismatch(_)
        | QmdbError::CorruptData(_)
        | QmdbError::CommonwareMerkle(_) => ConnectError::internal(err.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use buffa::Message as _;
    use connectrpc::ErrorCode;
    use exoware_sdk::proto::{
        decode_connect_error,
        google::rpc::{ErrorInfo, RetryInfo},
        query::Detail,
        with_error_info_detail, with_query_detail, with_retry_info_detail,
    };

    #[test]
    fn test_client_rpc_error_preserves_code_message_and_details() {
        let raw_detail = connectrpc::error::ErrorDetail {
            type_url: "type.googleapis.com/example.RawDetail".to_string(),
            value: Some("AQID".to_string()),
            debug: None,
        };
        let mut rpc_error = with_query_detail(
            with_retry_info_detail(
                with_error_info_detail(
                    ConnectError::new(ErrorCode::Unavailable, "retry me"),
                    ErrorInfo {
                        reason: "TEST_REASON".to_string(),
                        domain: "qmdb".to_string(),
                        ..Default::default()
                    },
                ),
                RetryInfo::decode_from_slice(&[0x0a, 0x04, 0x08, 0x01, 0x10, 0x02])
                    .expect("decode retry detail fixture"),
            ),
            Detail {
                sequence_number: 42,
                ..Default::default()
            },
        )
        .with_detail(raw_detail.clone());
        rpc_error.response_headers_mut().insert(
            "set-cookie",
            "store-affinity=worker-1; Path=/".parse().unwrap(),
        );
        rpc_error
            .trailers_mut()
            .insert("x-store-trailer", "private".parse().unwrap());

        let converted =
            qmdb_error_to_connect(QmdbError::Client(ClientError::Rpc(Box::new(rpc_error))));

        assert_eq!(converted.code, ErrorCode::Unavailable);
        assert_eq!(converted.message.as_deref(), Some("retry me"));
        assert!(converted.response_headers().is_empty());
        assert!(converted.trailers().is_empty());
        assert_eq!(
            converted.details.last().unwrap().type_url,
            raw_detail.type_url
        );
        assert_eq!(converted.details.last().unwrap().value, raw_detail.value);

        let decoded = decode_connect_error(&converted).expect("decode preserved details");
        assert_eq!(decoded.error_info.unwrap().reason, "TEST_REASON");
        assert_eq!(
            decoded
                .retry_info
                .unwrap()
                .retry_delay
                .as_option()
                .unwrap()
                .seconds,
            1
        );
        assert_eq!(decoded.query_detail.unwrap().sequence_number, 42);
        assert_eq!(decoded.other_details.len(), 1);
        assert_eq!(
            decoded.other_details[0].type_url,
            "type.googleapis.com/example.RawDetail"
        );
        assert_eq!(decoded.other_details[0].value.as_ref(), &[1, 2, 3]);
    }

    fn assert_response_too_large(err: &ConnectError, expected_max: usize) {
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        let decoded = decode_connect_error(err).expect("decode ErrorInfo");
        let info = decoded
            .error_info
            .expect("RESPONSE_TOO_LARGE ErrorInfo detail");
        assert_eq!(info.domain, crate::error::RESPONSE_TOO_LARGE_ERROR_DOMAIN);
        assert_eq!(info.reason, crate::error::RESPONSE_TOO_LARGE_ERROR_REASON);
        let bytes: usize = info
            .metadata
            .get("bytes")
            .expect("bytes metadata")
            .parse()
            .expect("numeric bytes");
        let max_bytes: usize = info
            .metadata
            .get("max_bytes")
            .expect("max_bytes metadata")
            .parse()
            .expect("numeric max_bytes");
        assert_eq!(max_bytes, expected_max);
        assert!(bytes > max_bytes, "expected {bytes} > {max_bytes}");
    }

    #[test]
    fn response_too_large_maps_to_invalid_argument_with_error_info() {
        let converted = qmdb_error_to_connect(crate::error::response_too_large(10, 5));
        assert_response_too_large(&converted, 5);
    }

    #[tokio::test]
    async fn unary_handlers_enforce_response_byte_cap_on_every_rpc() {
        use crate::{
            proof::{
                CurrentOperationRangeProof, KeyLookupProof, KeyRangeProof, KeyValueProof,
                MultiProofOperations, OperationMultiProof, OperationRangeProof,
            },
            service::proto::qmdb::v1::{
                CurrentOperationService as _, GetCurrentOperationRangeRequest,
                GetCurrentOperationRangeRequestView, GetManyRequest, GetManyRequestView,
                GetOperationRangeRequest, GetOperationRangeRequestView, GetOperationsRequest,
                GetOperationsRequestView, GetRangeRequest, GetRangeRequestView, GetRequest,
                GetRequestView, KeyLookupService as _, OperationLogService as _,
                OrderedKeyRangeService as _,
            },
            ResolvedTip,
        };
        use buffa::view::OwnedView;
        use bytes::Bytes;
        use commonware_codec::{Encode as _, RangeCfg};
        use commonware_cryptography::{sha256::Digest as Sha256Digest, Sha256};
        use commonware_storage::{
            merkle::{self, mmr, Location, Proof},
            qmdb::{
                any::ordered,
                current::proof::{constant::OperationProof, RangeProof},
                value::VariableEncoding,
            },
        };
        use commonware_utils::bitmap::BitMap;
        use connectrpc::{RequestContext, ServiceRequest};
        use exoware_sdk::StoreClient;
        use std::{
            future::Future,
            sync::{Arc, Mutex},
        };

        type TestOp = ordered::Operation<mmr::Family, Vec<u8>, VariableEncoding<Vec<u8>>>;

        #[derive(Clone, Copy)]
        enum Mode {
            RejectInReader,
            OversizedProof,
        }

        struct StubReader {
            mode: Mode,
            seen_budget: Mutex<Option<Option<usize>>>,
        }

        impl StubReader {
            fn new(mode: Mode) -> Arc<Self> {
                Arc::new(Self {
                    mode,
                    seen_budget: Mutex::new(None),
                })
            }

            fn record(&self, budget: Option<usize>) -> Result<(), QmdbError> {
                *self.seen_budget.lock().unwrap() = Some(budget);
                if matches!(self.mode, Mode::RejectInReader) {
                    let cap = budget.expect("handler must pass Some(max_response_bytes)");
                    return Err(crate::error::response_too_large(cap + 1, cap));
                }
                Ok(())
            }

            fn take_seen(&self) -> Option<Option<usize>> {
                self.seen_budget.lock().unwrap().take()
            }
        }

        fn oversized_key_value_proof() -> KeyValueProof<Sha256Digest, TestOp, 8, mmr::Family> {
            let mut status = BitMap::<8>::new();
            status.push(true);
            let proof = OperationProof::build::<Sha256>(
                &status,
                merkle::ElementPlan::new(Location::new(1), Location::new(0)).unwrap(),
                |_| Some(Sha256::fill(0xAA)),
                Location::new(0),
                Sha256::fill(0xBB),
            )
            .unwrap();
            KeyValueProof {
                tip: Location::new(0),
                root: Sha256::fill(0xCC),
                proof,
                operation: ordered::Operation::Update(ordered::Update {
                    key: b"k".to_vec(),
                    value: vec![0x5A; 256],
                    next_key: b"k".to_vec(),
                }),
            }
        }

        impl KeyLookupReader<8> for StubReader {
            type Family = mmr::Family;
            type Digest = Sha256Digest;
            type Key = Vec<u8>;
            type Operation = TestOp;
            type Lookup = KeyLookupProof<Sha256Digest, Vec<u8>, Vec<u8>, 8, mmr::Family>;

            fn key_value_proof(
                &self,
                _tip: Location<mmr::Family>,
                _key: &Vec<u8>,
                _min_sequence_number: Option<u64>,
            ) -> impl Future<
                Output = Result<KeyValueProof<Sha256Digest, TestOp, 8, mmr::Family>, QmdbError>,
            > + Send {
                async { Ok(oversized_key_value_proof()) }
            }

            fn key_lookup_proofs(
                &self,
                _tip: Location<mmr::Family>,
                _keys: &[Vec<u8>],
                _min_sequence_number: Option<u64>,
                max_response_bytes: Option<usize>,
            ) -> impl Future<Output = Result<Vec<Self::Lookup>, QmdbError>> + Send {
                let res = self
                    .record(max_response_bytes)
                    .map(|()| vec![KeyLookupProof::Hit(oversized_key_value_proof())]);
                async move { res }
            }
        }

        impl KeyRangeReader<8> for StubReader {
            type Family = mmr::Family;
            type Digest = Sha256Digest;
            type Key = Vec<u8>;
            type Value = Vec<u8>;
            type Encoding = VariableEncoding<Vec<u8>>;

            fn key_range_proof(
                &self,
                _tip: Location<mmr::Family>,
                _start_key: Vec<u8>,
                _end_key: Option<Vec<u8>>,
                _limit: u32,
                _min_sequence_number: Option<u64>,
                max_response_bytes: Option<usize>,
            ) -> impl Future<
                Output = Result<
                    KeyRangeProof<Sha256Digest, Vec<u8>, Vec<u8>, 8, mmr::Family>,
                    QmdbError,
                >,
            > + Send {
                let res = self.record(max_response_bytes).map(|()| KeyRangeProof {
                    tip: Location::new(0),
                    root: Sha256::fill(0xCC),
                    entries: vec![oversized_key_value_proof()],
                    start_proof: None,
                });
                async move { res }
            }
        }

        impl CurrentOperationReader<8> for StubReader {
            type Family = mmr::Family;
            type Digest = Sha256Digest;
            type Operation = TestOp;

            fn current_operation_range_proof(
                &self,
                _tip: Location<mmr::Family>,
                _start_location: Location<mmr::Family>,
                _max_locations: u32,
                _min_sequence_number: Option<u64>,
                max_response_bytes: Option<usize>,
            ) -> impl Future<
                Output = Result<
                    CurrentOperationRangeProof<Sha256Digest, TestOp, 8, mmr::Family>,
                    QmdbError,
                >,
            > + Send {
                let res = self.record(max_response_bytes).map(|()| {
                    let mut status = BitMap::<8>::new();
                    status.push(true);
                    let proof = RangeProof::build::<Sha256, 8>(
                        &status,
                        merkle::RangePlan::new(
                            Location::new(1),
                            Location::new(0)..Location::new(1),
                        )
                        .unwrap(),
                        |_| Some(Sha256::fill(0xAA)),
                        Location::new(0),
                        Sha256::fill(0xBB),
                    )
                    .unwrap();
                    CurrentOperationRangeProof {
                        tip: Location::new(0),
                        root: Sha256::fill(0xCC),
                        start_location: Location::new(0),
                        proof,
                        operations: vec![ordered::Operation::Update(ordered::Update {
                            key: b"k".to_vec(),
                            value: vec![0x5A; 256],
                            next_key: b"k".to_vec(),
                        })],
                        chunks: vec![[1u8; 8]],
                    }
                });
                async move { res }
            }
        }

        impl OperationLogReader for StubReader {
            type Family = mmr::Family;
            type Digest = Sha256Digest;

            fn inspect_operation_kv<T>(
                &self,
                _location: Location<mmr::Family>,
                _bytes: &[u8],
                inspect: impl FnOnce(Option<&[u8]>, Option<&[u8]>) -> T,
            ) -> Result<T, QmdbError> {
                Ok(inspect(None, None))
            }

            fn resolve_tip(
                &self,
                tip: Location<mmr::Family>,
                _min_sequence_number: Option<u64>,
            ) -> impl Future<Output = Result<ResolvedTip<mmr::Family>, QmdbError>> + Send
            {
                async move {
                    Ok(ResolvedTip {
                        tip,
                        sequence_number: 1,
                    })
                }
            }

            fn observe_published(&self, _location: Location<mmr::Family>, _sequence: u64) {}

            fn operation_range_proof_at(
                &self,
                _resolved: ResolvedTip<mmr::Family>,
                _start_location: Location<mmr::Family>,
                _max_locations: u32,
                max_response_bytes: Option<usize>,
            ) -> impl Future<
                Output = Result<OperationRangeProof<Sha256Digest, mmr::Family>, QmdbError>,
            > + Send {
                let res = self
                    .record(max_response_bytes)
                    .map(|()| OperationRangeProof {
                        tip: Location::new(0),
                        ops_root: Sha256::fill(0x11),
                        ops_root_witness: None,
                        start_location: Location::new(0),
                        pinned_nodes: Vec::new(),
                        proof: Proof {
                            leaves: Location::new(1),
                            inactive_peaks: 0,
                            digests: Vec::new(),
                        },
                        encoded_operations: vec![Bytes::from(vec![0xAA; 256])],
                    });
                async move { res }
            }

            fn operation_multi_proof_at(
                &self,
                _resolved: ResolvedTip<mmr::Family>,
                _operations: MultiProofOperations<'_, mmr::Family>,
                max_response_bytes: Option<usize>,
            ) -> impl Future<
                Output = Result<OperationMultiProof<Sha256Digest, mmr::Family>, QmdbError>,
            > + Send {
                let res = self
                    .record(max_response_bytes)
                    .map(|()| OperationMultiProof {
                        tip: Location::new(0),
                        ops_root: Sha256::fill(0x22),
                        ops_root_witness: None,
                        proof: Proof {
                            leaves: Location::new(1),
                            inactive_peaks: 0,
                            digests: Vec::new(),
                        },
                        encoded_operations: vec![(Location::new(0), Bytes::from(vec![0xBB; 256]))],
                    });
                async move { res }
            }
        }

        const CAP: usize = 64;
        let encoded_key = b"k".to_vec().encode();
        let key_cfg = (RangeCfg::from(0..=64), ());
        let store = StoreClient::new("http://127.0.0.1:1").unprefixed();

        // Get: single-key lookup enforces the cap at encode time.
        {
            let reader = StubReader::new(Mode::OversizedProof);
            let server =
                KeyLookupServer::<_, 8>::new(reader, key_cfg.clone()).with_max_response_bytes(CAP);
            let owned = OwnedView::<GetRequestView<'static>>::decode(
                GetRequest {
                    tip: 0,
                    key: encoded_key.clone(),
                    ..Default::default()
                }
                .encode_to_bytes(),
            )
            .unwrap();
            let req = ServiceRequest::<GetRequest>::from_parts(owned.reborrow(), owned.bytes());
            let err = server
                .get(RequestContext::default(), req)
                .await
                .unwrap_err();
            assert_response_too_large(&err, CAP);
        }

        // All multi-item unary RPCs enforce the cap both in the reader budget and at encode time.
        for mode in [Mode::RejectInReader, Mode::OversizedProof] {
            let reader = StubReader::new(mode);
            let lookup = KeyLookupServer::<_, 8>::new(reader.clone(), key_cfg.clone())
                .with_max_response_bytes(CAP);
            let range = KeyRangeServer::<_, 8>::new(reader.clone(), key_cfg.clone())
                .with_max_response_bytes(CAP);
            let current =
                CurrentOperationServer::<_, 8>::new(reader.clone()).with_max_response_bytes(CAP);
            let op_log =
                OperationLogServer::new(reader.clone(), store.clone()).with_max_response_bytes(CAP);

            let owned = OwnedView::<GetManyRequestView<'static>>::decode(
                GetManyRequest {
                    tip: 0,
                    keys: vec![encoded_key.clone()],
                    ..Default::default()
                }
                .encode_to_bytes(),
            )
            .unwrap();
            let err = lookup
                .get_many(
                    RequestContext::default(),
                    ServiceRequest::<GetManyRequest>::from_parts(owned.reborrow(), owned.bytes()),
                )
                .await
                .unwrap_err();
            assert_eq!(reader.take_seen(), Some(Some(CAP)));
            assert_response_too_large(&err, CAP);

            let owned = OwnedView::<GetRangeRequestView<'static>>::decode(
                GetRangeRequest {
                    tip: 0,
                    start_key: encoded_key.clone(),
                    limit: 1,
                    ..Default::default()
                }
                .encode_to_bytes(),
            )
            .unwrap();
            let err = range
                .get_range(
                    RequestContext::default(),
                    ServiceRequest::<GetRangeRequest>::from_parts(owned.reborrow(), owned.bytes()),
                )
                .await
                .unwrap_err();
            assert_eq!(reader.take_seen(), Some(Some(CAP)));
            assert_response_too_large(&err, CAP);

            let owned = OwnedView::<GetCurrentOperationRangeRequestView<'static>>::decode(
                GetCurrentOperationRangeRequest {
                    tip: 0,
                    start_location: 0,
                    max_locations: 1,
                    ..Default::default()
                }
                .encode_to_bytes(),
            )
            .unwrap();
            let err = current
                .get_current_operation_range(
                    RequestContext::default(),
                    ServiceRequest::<GetCurrentOperationRangeRequest>::from_parts(
                        owned.reborrow(),
                        owned.bytes(),
                    ),
                )
                .await
                .unwrap_err();
            assert_eq!(reader.take_seen(), Some(Some(CAP)));
            assert_response_too_large(&err, CAP);

            let owned = OwnedView::<GetOperationRangeRequestView<'static>>::decode(
                GetOperationRangeRequest {
                    tip: 0,
                    start_location: 0,
                    max_locations: 1,
                    ..Default::default()
                }
                .encode_to_bytes(),
            )
            .unwrap();
            let err = op_log
                .get_operation_range(
                    RequestContext::default(),
                    ServiceRequest::<GetOperationRangeRequest>::from_parts(
                        owned.reborrow(),
                        owned.bytes(),
                    ),
                )
                .await
                .unwrap_err();
            assert_eq!(reader.take_seen(), Some(Some(CAP)));
            assert_response_too_large(&err, CAP);

            let owned = OwnedView::<GetOperationsRequestView<'static>>::decode(
                GetOperationsRequest {
                    tip: 0,
                    locations: vec![0],
                    ..Default::default()
                }
                .encode_to_bytes(),
            )
            .unwrap();
            let err = op_log
                .get_operations(
                    RequestContext::default(),
                    ServiceRequest::<GetOperationsRequest>::from_parts(
                        owned.reborrow(),
                        owned.bytes(),
                    ),
                )
                .await
                .unwrap_err();
            assert_eq!(reader.take_seen(), Some(Some(CAP)));
            assert_response_too_large(&err, CAP);
        }
    }
}
