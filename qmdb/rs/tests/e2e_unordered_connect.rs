//! Unordered QMDB ConnectRPC e2e: streamed operation range proofs plus client-side
//! validation of tampered proofs.

mod common;

use bytes::Bytes;
use commonware_cryptography::Sha256;
use commonware_macros::boxed;
use commonware_runtime::{tokio as cw_tokio, Runner as _};
use commonware_storage::{
    merkle::{mmb, mmr, Location, Proof},
    qmdb::{
        any::unordered::variable::{
            Db as LocalUnorderedDb, Operation as UnorderedQmdbOperation,
            Update as UnorderedQmdbUpdate,
        },
        current::unordered::variable::Db as LocalCurrentUnorderedDb,
    },
    translator::TwoCap,
};
use commonware_utils::{NZUsize, NZU16, NZU32, NZU64};
use connectrpc::{client::ClientConfig, ErrorCode};
use exoware_qmdb::{
    adapter::upload::Publication,
    service::{
        client::rpc::{CurrentOperationClient, OperationLogClient, VerifiedSubscribeFrame},
        proto::qmdb::v1::{
            GetCurrentOperationRangeRequest as ProtoGetCurrentOperationRangeRequest,
            GetManyRequest as ProtoGetManyRequest,
            GetOperationRangeRequest as ProtoGetOperationRangeRequest,
            GetOperationsRequest as ProtoGetOperationsRequest,
            GetRangeRequest as ProtoGetRangeRequest, GetRequest as ProtoGetRequest,
            KeyLookupServiceClient, OrderedKeyRangeServiceClient,
            SubscribeRequest as ProtoSubscribeRequest,
        },
    },
    QmdbError, MAX_OPERATION_SIZE,
};
use exoware_sdk::{proto::PreferZstdHttpClient, PrefixedStoreClient, StoreClient};
use std::{num::NonZeroU64, time::Duration};

const N: usize = 32;
type Digest = commonware_cryptography::sha256::Digest;
type BatchProof = Proof<mmr::Family, Digest>;
type BatchOperation = UnorderedQmdbOperation<mmr::Family, Vec<u8>, Vec<u8>>;
type MmbBatchProof = Proof<mmb::Family, Digest>;
type MmbBatchOperation = UnorderedQmdbOperation<mmb::Family, Vec<u8>, Vec<u8>>;
type FixedKeyOperation = UnorderedQmdbOperation<mmr::Family, Digest, Vec<u8>>;
type FixedKeyPublication =
    Publication<mmr::Family, Digest, UnorderedQmdbUpdate<Digest, Vec<u8>>, N>;
type AnyDb = LocalUnorderedDb<
    mmr::Family,
    cw_tokio::Context,
    Vec<u8>,
    Vec<u8>,
    Sha256,
    TwoCap,
    commonware_parallel::Sequential,
>;
type MmbAnyDb = LocalUnorderedDb<
    mmb::Family,
    cw_tokio::Context,
    Vec<u8>,
    Vec<u8>,
    Sha256,
    TwoCap,
    commonware_parallel::Sequential,
>;
type CurrentDb = LocalCurrentUnorderedDb<
    mmr::Family,
    cw_tokio::Context,
    Digest,
    Vec<u8>,
    Sha256,
    TwoCap,
    N,
    commonware_parallel::Sequential,
>;

async fn spawn_qmdb_range_server(
    store: PrefixedStoreClient,
) -> (tokio::task::JoinHandle<()>, String) {
    common::spawn_connect_service(
        exoware_qmdb::service::server::unordered_operation_log_stack::<
            mmr::Family,
            Sha256,
            Vec<u8>,
            Vec<u8>,
            N,
            commonware_storage::qmdb::value::VariableEncoding<Vec<u8>>,
        >(store, op_cfg()),
    )
    .await
}

async fn spawn_mmb_qmdb_range_server(
    store: PrefixedStoreClient,
) -> (tokio::task::JoinHandle<()>, String) {
    common::spawn_connect_service(
        exoware_qmdb::service::server::unordered_operation_log_stack::<
            mmb::Family,
            Sha256,
            Vec<u8>,
            Vec<u8>,
            N,
            commonware_storage::qmdb::value::VariableEncoding<Vec<u8>>,
        >(store, op_cfg()),
    )
    .await
}

async fn spawn_qmdb_full_server(
    store: PrefixedStoreClient,
) -> (tokio::task::JoinHandle<()>, String) {
    common::spawn_connect_service(exoware_qmdb::service::server::unordered_stack::<
        mmr::Family,
        Sha256,
        Digest,
        Vec<u8>,
        N,
        commonware_storage::qmdb::value::VariableEncoding<Vec<u8>>,
    >(store, fixed_key_op_cfg(), ()))
    .await
}

fn operation_log_client(
    base: &str,
) -> OperationLogClient<PreferZstdHttpClient, mmr::Family, Sha256, BatchOperation> {
    OperationLogClient::plaintext(base, op_cfg())
}

fn mmb_operation_log_client(
    base: &str,
) -> OperationLogClient<PreferZstdHttpClient, mmb::Family, Sha256, MmbBatchOperation> {
    OperationLogClient::plaintext(base, op_cfg())
}

type RpcLookupVerifier = exoware_qmdb::service::client::rpc::UnorderedLookupVerifier<
    mmr::Family,
    Sha256,
    Digest,
    Vec<u8>,
    N,
    commonware_storage::qmdb::value::VariableEncoding<Vec<u8>>,
>;

/// Request-level verifying client, for responses the typed API cannot shape.
fn key_lookup_rpc_verifier(
    base: &str,
) -> exoware_qmdb::service::client::rpc::KeyLookupClient<PreferZstdHttpClient, RpcLookupVerifier> {
    exoware_qmdb::service::client::rpc::KeyLookupClient::new(
        PreferZstdHttpClient::plaintext(),
        ClientConfig::new(base.parse().expect("qmdb uri")),
        RpcLookupVerifier::new(fixed_key_op_cfg()),
    )
}

fn key_lookup_client(
    base: &str,
) -> exoware_qmdb::service::client::Unordered<
    PreferZstdHttpClient,
    mmr::Family,
    Sha256,
    Digest,
    Vec<u8>,
    N,
> {
    exoware_qmdb::service::client::Unordered::plaintext(base, fixed_key_op_cfg())
}

fn current_operation_client(
    base: &str,
) -> CurrentOperationClient<PreferZstdHttpClient, mmr::Family, Sha256, FixedKeyOperation, N> {
    CurrentOperationClient::plaintext(base, fixed_key_op_cfg())
}

fn key_lookup_rpc_client(base: &str) -> KeyLookupServiceClient<PreferZstdHttpClient> {
    KeyLookupServiceClient::new(
        PreferZstdHttpClient::plaintext(),
        ClientConfig::new(base.parse().expect("qmdb uri")),
    )
}

fn ordered_range_rpc_client(base: &str) -> OrderedKeyRangeServiceClient<PreferZstdHttpClient> {
    OrderedKeyRangeServiceClient::new(
        PreferZstdHttpClient::plaintext(),
        ClientConfig::new(base.parse().expect("qmdb uri")),
    )
}

fn op_cfg() -> <BatchOperation as commonware_codec::Read>::Cfg {
    (
        ((0..=MAX_OPERATION_SIZE).into(), ()),
        ((0..=MAX_OPERATION_SIZE).into(), ()),
    )
}

fn fixed_key_op_cfg() -> <FixedKeyOperation as commonware_codec::Read>::Cfg {
    ((), ((0..=MAX_OPERATION_SIZE).into(), ()))
}

struct AnySourceBatch {
    operations: Vec<BatchOperation>,
    root: Digest,
    inactivity_floor: Location<mmr::Family>,
}

struct MmbAnySourceBatch {
    operations: Vec<MmbBatchOperation>,
    root: Digest,
    inactivity_floor: Location<mmb::Family>,
}

struct CurrentSourceBatch {
    latest_location: Location<mmr::Family>,
    alpha: Digest,
    beta: Digest,
    root: Digest,
    operations: Vec<FixedKeyOperation>,
    publications: Vec<FixedKeyPublication>,
}

async fn build_any_source_batch() -> AnySourceBatch {
    tokio::task::spawn_blocking(|| {
        cw_tokio::Runner::default().start(|context| async move {
            use commonware_runtime::{buffer::paged::CacheRef, Supervisor as _};
            let page_cache = CacheRef::new(NZU16!(64), NZUsize!(8));
            let cfg = common::any_variable_config(
                "any_unordered_variable_mmr_connect_source",
                page_cache,
                (
                    ((0..=MAX_OPERATION_SIZE).into(), ()),
                    ((0..=MAX_OPERATION_SIZE).into(), ()),
                ),
                NZU64!(8),
            );
            let mut db: AnyDb = AnyDb::init(
                context.child("any_unordered_variable_mmr_connect_source"),
                cfg,
                None,
            )
            .await
            .expect("init");

            let mut ops = Vec::new();
            let mut inactivity_floor = Location::<mmr::Family>::new(0);
            for batch_index in 0..64 {
                let finalized = {
                    let batch = db
                        .new_batch()
                        .write(b"alpha".to_vec(), Some(b"one".to_vec()))
                        .write(
                            format!("k-{batch_index:08}").into_bytes(),
                            Some(b"two".to_vec()),
                        );
                    batch.merkleize(&db).await.expect("merkleize")
                };
                db = db.apply_batch(finalized).await.expect("apply");

                let latest = db.bounds().end - 1;
                let n = NonZeroU64::new(*latest + 1).unwrap();
                let (_proof, cumulative): (BatchProof, Vec<BatchOperation>) = db
                    .historical_proof(latest + 1, Location::new(0), n)
                    .await
                    .expect("proof");
                inactivity_floor = latest_inactivity_floor(&cumulative);
                ops = cumulative;
                if *inactivity_floor > 0 {
                    break;
                }
            }
            assert!(
                *inactivity_floor > 0,
                "unordered MMR subscribe fixture must exercise nonzero inactivity floor"
            );
            let root = db.root();

            db = db.sync().await.expect("sync");
            db.destroy().await.expect("destroy");

            AnySourceBatch {
                operations: ops,
                root,
                inactivity_floor,
            }
        })
    })
    .await
    .expect("join")
}

fn latest_inactivity_floor(operations: &[BatchOperation]) -> Location<mmr::Family> {
    operations
        .iter()
        .rev()
        .find_map(|operation| match operation {
            BatchOperation::Commit(_, floor) => Some(*floor),
            _ => None,
        })
        .expect("operations must contain a commit")
}

async fn build_mmb_any_source_batch() -> MmbAnySourceBatch {
    tokio::task::spawn_blocking(|| {
        cw_tokio::Runner::default().start(|context| async move {
            use commonware_runtime::{buffer::paged::CacheRef, Supervisor as _};
            let page_cache = CacheRef::new(NZU16!(64), NZUsize!(8));
            let cfg = common::any_variable_config(
                "any_unordered_variable_mmb_connect_source",
                page_cache,
                (
                    ((0..=MAX_OPERATION_SIZE).into(), ()),
                    ((0..=MAX_OPERATION_SIZE).into(), ()),
                ),
                NZU64!(8),
            );
            let mut db: MmbAnyDb = MmbAnyDb::init(
                context.child("any_unordered_variable_mmb_connect_source"),
                cfg,
                None,
            )
            .await
            .expect("init");

            let mut ops = Vec::new();
            let mut inactivity_floor = Location::<mmb::Family>::new(0);
            for batch_index in 0..64 {
                let finalized = {
                    let batch = db
                        .new_batch()
                        .write(b"alpha".to_vec(), Some(b"one".to_vec()))
                        .write(
                            format!("k-{batch_index:08}").into_bytes(),
                            Some(b"two".to_vec()),
                        );
                    batch.merkleize(&db).await.expect("merkleize")
                };
                db = db.apply_batch(finalized).await.expect("apply");

                let latest = db.bounds().end - 1;
                let n = NonZeroU64::new(*latest + 1).unwrap();
                let (_proof, cumulative): (MmbBatchProof, Vec<MmbBatchOperation>) = db
                    .historical_proof(latest + 1, Location::new(0), n)
                    .await
                    .expect("proof");
                inactivity_floor = latest_mmb_inactivity_floor(&cumulative);
                ops = cumulative;
                if *inactivity_floor > 0 {
                    break;
                }
            }
            assert!(
                *inactivity_floor > 0,
                "unordered MMB subscribe fixture must exercise nonzero inactivity floor"
            );
            let root = db.root();

            db = db.sync().await.expect("sync");
            db.destroy().await.expect("destroy");

            MmbAnySourceBatch {
                operations: ops,
                root,
                inactivity_floor,
            }
        })
    })
    .await
    .expect("join")
}

fn latest_mmb_inactivity_floor(operations: &[MmbBatchOperation]) -> Location<mmb::Family> {
    operations
        .iter()
        .rev()
        .find_map(|operation| match operation {
            MmbBatchOperation::Commit(_, floor) => Some(*floor),
            _ => None,
        })
        .expect("operations must contain a commit")
}

async fn build_current_source_batch() -> CurrentSourceBatch {
    tokio::task::spawn_blocking(|| {
        cw_tokio::Runner::default().start(|context| async move {
            use commonware_runtime::{buffer::paged::CacheRef, Supervisor as _};
            let page_cache = CacheRef::new(NZU16!(64), NZUsize!(8));
            let cfg = common::current_variable_config(
                "current_unordered_variable_mmr_connect_source",
                page_cache,
                fixed_key_op_cfg(),
                NZU64!(8),
            );
            let mut db: CurrentDb = CurrentDb::init(
                context.child("current_unordered_variable_mmr_connect_source"),
                cfg,
                None,
            )
            .await
            .expect("init");
            let initial = Publication::initial(&db).expect("initial publication must be readable");

            let alpha = Sha256::fill(0xA1);
            let beta = Sha256::fill(0xB2);
            let finalized = {
                let batch = db
                    .new_batch()
                    .write(alpha, Some(b"one".to_vec()))
                    .write(beta, Some(b"two".to_vec()));
                batch.merkleize(&db).await.expect("merkleize")
            };
            let publication =
                Publication::from_batch(&finalized, &db).expect("publication must be readable");
            db = db.apply_batch(finalized).await.expect("apply");

            let root = db.root();
            let latest = db.bounds().end - 1;
            let n = NonZeroU64::new(*latest + 1).unwrap();
            let (_proof, ops): (BatchProof, Vec<FixedKeyOperation>) = db
                .ops_historical_proof(latest + 1, Location::new(0), n)
                .await
                .expect("proof");

            db = db.sync().await.expect("sync");
            db.destroy().await.expect("destroy");

            CurrentSourceBatch {
                latest_location: latest,
                alpha,
                beta,
                root,
                operations: ops,
                publications: vec![initial, publication],
            }
        })
    })
    .await
    .expect("join")
}

async fn commit_upload(store_client: &StoreClient, batch: &AnySourceBatch) {
    common::commit_operations::<mmr::Family, BatchOperation>(
        &store_client.unprefixed(),
        &batch.operations,
        &op_cfg(),
    )
    .await
    .expect("commit upload");
}

async fn commit_mmb_upload(store_client: &StoreClient, batch: &MmbAnySourceBatch) {
    common::commit_operations::<mmb::Family, MmbBatchOperation>(
        &store_client.unprefixed(),
        &batch.operations,
        &op_cfg(),
    )
    .await
    .expect("commit upload");
}

async fn commit_current_upload(store_client: &StoreClient, batch: &CurrentSourceBatch) {
    common::commit_publications(&store_client.unprefixed(), &batch.publications)
        .await
        .expect("commit current upload");
}

fn latest_operation_for_fixed_key(
    operations: &[FixedKeyOperation],
    key: &[u8],
) -> (Location<mmr::Family>, FixedKeyOperation) {
    operations
        .iter()
        .enumerate()
        .rev()
        .find_map(|(index, operation)| match operation {
            FixedKeyOperation::Update(update) if update.0.as_ref() == key => {
                Some((Location::new(index as u64), operation.clone()))
            }
            FixedKeyOperation::Delete(found) if found.as_ref() == key => {
                Some((Location::new(index as u64), operation.clone()))
            }
            _ => None,
        })
        .expect("matching operation")
}

#[tokio::test]
async fn test_unordered_range_stack_does_not_expose_key_lookup_or_ordered_range_services() {
    let store_client = common::local_store_client().await;
    let (_qmdb_server, qmdb_url) = spawn_qmdb_range_server(store_client.unprefixed()).await;

    let err = key_lookup_rpc_client(&qmdb_url)
        .get_many(ProtoGetManyRequest {
            keys: vec![Bytes::from_static(b"alpha")],
            tip: 0,
            ..Default::default()
        })
        .await
        .expect_err("unordered stack should not expose KeyLookupService");
    assert_eq!(err.code, ErrorCode::Unimplemented);

    let err = ordered_range_rpc_client(&qmdb_url)
        .get_range(ProtoGetRangeRequest {
            start_key: Bytes::from_static(b"a"),
            limit: 1,
            tip: 0,
            ..Default::default()
        })
        .await
        .expect_err("unordered stack should not expose OrderedKeyRangeService");
    assert_eq!(err.code, ErrorCode::Unimplemented);
}

#[tokio::test]
async fn test_unordered_connect_get_operation_range_returns_verifiable_proof() {
    let store_client = common::local_store_client().await;
    let source = build_any_source_batch().await;
    commit_upload(&store_client, &source).await;

    let (_qmdb_server, qmdb_url) = spawn_qmdb_range_server(store_client.unprefixed()).await;
    let connect_client = operation_log_client(&qmdb_url);

    let request = ProtoGetOperationRangeRequest {
        tip: u64::try_from(source.operations.len() - 1).expect("tip fits"),
        start_location: 1,
        max_locations: 1,
        min_sequence_number: Some(u64::MAX),
        ..Default::default()
    };
    let error = common::operation_log_rpc_client(&qmdb_url)
        .get_operation_range(request.clone())
        .await
        .expect_err("caller floor must govern an uncached watermark lookup");
    assert_eq!(error.code, connectrpc::ErrorCode::Aborted);

    for min_sequence_number in [None, Some(1)] {
        let proof = connect_client
            .operation_range(
                ProtoGetOperationRangeRequest {
                    tip: u64::try_from(source.operations.len() - 1).expect("tip fits"),
                    start_location: 1,
                    max_locations: 1,
                    min_sequence_number,
                    ..Default::default()
                },
                &source.root,
            )
            .await
            .expect("get operation range");

        assert_eq!(proof.root, source.root);
        assert_eq!(proof.start_location, Location::new(1));
        assert_eq!(proof.operations, vec![source.operations[1].clone()]);
    }

    let response = common::operation_log_rpc_client(&qmdb_url)
        .get_operation_range(request)
        .await
        .expect("cached publication evidence fixes the downstream read floor")
        .into_owned();
    assert!(response.proof.as_option().is_some());
}

#[tokio::test]
async fn test_unordered_connect_get_operations_returns_verifiable_multi_proof() {
    let store_client = common::local_store_client().await;
    let source = build_any_source_batch().await;
    commit_upload(&store_client, &source).await;

    let (_qmdb_server, qmdb_url) = spawn_qmdb_range_server(store_client.unprefixed()).await;
    let tip = u64::try_from(source.operations.len() - 1).expect("tip fits");
    let locations = vec![0, tip / 2, tip];
    let verified = operation_log_client(&qmdb_url)
        .operations(
            ProtoGetOperationsRequest {
                tip,
                locations: locations.clone(),
                ..Default::default()
            },
            &source.root,
        )
        .await
        .expect("get operations");

    assert_eq!(verified.root, source.root);
    assert_eq!(
        verified.operations,
        locations
            .iter()
            .map(|&location| (
                Location::new(location),
                source.operations[location as usize].clone()
            ))
            .collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn test_unordered_current_get_operations_authenticates_ops_root_witness() {
    let store_client = common::local_store_client().await;
    let source = build_current_source_batch().await;
    commit_current_upload(&store_client, &source).await;

    let (_qmdb_server, qmdb_url) = spawn_qmdb_full_server(store_client.unprefixed()).await;
    let client = OperationLogClient::<PreferZstdHttpClient, mmr::Family, Sha256, FixedKeyOperation>::plaintext(
        &qmdb_url,
        fixed_key_op_cfg(),
    );
    let tip = source.latest_location.as_u64();
    let request = ProtoGetOperationsRequest {
        tip,
        locations: vec![0, tip],
        ..Default::default()
    };

    // The trusted root is the current root. The witness binds the ops root to it.
    let verified = client
        .operations(request.clone(), &source.root)
        .await
        .expect("get operations under current root");
    assert_eq!(verified.root, source.root);
    assert_eq!(
        verified.operations,
        vec![
            (Location::new(0), source.operations[0].clone()),
            (Location::new(tip), source.operations[tip as usize].clone()),
        ]
    );

    let error = client
        .operations(request, &Sha256::fill(0xAB))
        .await
        .expect_err("witness must not verify under another root");
    assert!(matches!(
        error,
        QmdbError::ProofVerification {
            kind: exoware_qmdb::ProofKind::OperationMulti
        }
    ));
}

#[tokio::test]
async fn test_unordered_current_operations_return_the_current_root() {
    let store_client = common::local_store_client().await;
    let source = build_current_source_batch().await;
    commit_current_upload(&store_client, &source).await;

    let (_qmdb_server, qmdb_url) = spawn_qmdb_full_server(store_client.unprefixed()).await;
    let tip = source.latest_location;
    let locations = [Location::new(0), tip];
    let expected = locations
        .iter()
        .map(|&location| {
            (
                location,
                source.operations[location.as_u64() as usize].clone(),
            )
        })
        .collect::<Vec<_>>();

    // The native reader derives the current root from the stored witness.
    let native = exoware_qmdb::adapter::Unordered::<mmr::Family, Sha256, Digest, Vec<u8>, N>::new(
        store_client.unprefixed(),
        fixed_key_op_cfg(),
    )
    .operations(tip, &locations, None)
    .await
    .expect("native operations");
    assert_eq!(native.tip, tip);
    assert_eq!(native.root, source.root);
    assert_eq!(native.operations, expected);

    // The per-kind client verifies the same operations against the trusted root.
    let client = key_lookup_client(&qmdb_url);
    let verified = client
        .operations(tip, &locations, None, &source.root)
        .await
        .expect("client operations");
    assert_eq!(verified, native);
    assert!(client
        .operations(tip, &locations, None, &Sha256::fill(0xAB))
        .await
        .is_err());
}

#[tokio::test]
async fn test_unordered_connect_get_hits_returns_present_keys() {
    let store_client = common::local_store_client().await;
    let source = build_current_source_batch().await;
    commit_current_upload(&store_client, &source).await;

    let (_qmdb_server, qmdb_url) = spawn_qmdb_full_server(store_client.unprefixed()).await;
    let connect_client = key_lookup_client(&qmdb_url);

    let results = connect_client
        .get_hits(
            source.latest_location,
            &[source.alpha, source.beta],
            None,
            &source.root,
        )
        .await
        .expect("get_hits");

    let expected_alpha = latest_operation_for_fixed_key(&source.operations, source.alpha.as_ref());
    let expected_beta = latest_operation_for_fixed_key(&source.operations, source.beta.as_ref());
    assert_eq!(results.len(), 2);
    assert_eq!(results[0].root, source.root);
    assert_eq!(results[0].location, expected_alpha.0);
    assert_eq!(results[0].operation, expected_alpha.1);
    assert_eq!(results[1].root, source.root);
    assert_eq!(results[1].location, expected_beta.0);
    assert_eq!(results[1].operation, expected_beta.1);

    let one = connect_client
        .get(source.latest_location, &source.alpha, None, &source.root)
        .await
        .expect("get");
    assert_eq!(one.location, expected_alpha.0);
    assert_eq!(one.operation, expected_alpha.1);
}

#[tokio::test]
async fn test_unordered_current_operation_range_connect_returns_verifiable_proof() {
    let store_client = common::local_store_client().await;
    let source = build_current_source_batch().await;
    commit_current_upload(&store_client, &source).await;

    let (_qmdb_server, qmdb_url) = spawn_qmdb_full_server(store_client.unprefixed()).await;
    let connect_client = current_operation_client(&qmdb_url);

    let proof = connect_client
        .current_operation_range(
            ProtoGetCurrentOperationRangeRequest {
                tip: source.latest_location.as_u64(),
                start_location: 0,
                max_locations: source.operations.len() as u32,
                ..Default::default()
            },
            &source.root,
        )
        .await
        .expect("current operation range");

    assert_eq!(proof.root, source.root);
    assert_eq!(proof.start_location, Location::new(0));
    assert_eq!(proof.operations, source.operations);
    assert!(!proof.chunks.is_empty());
}

#[tokio::test]
async fn test_unordered_current_endpoints_enforce_optional_sequence_minimum() {
    let store_client = common::local_store_client().await;
    let source = build_current_source_batch().await;
    commit_current_upload(&store_client, &source).await;

    let (_qmdb_server, qmdb_url) = spawn_qmdb_full_server(store_client.unprefixed()).await;
    let lookup = key_lookup_rpc_client(&qmdb_url);
    let current = current_operation_client(&qmdb_url);
    let missing = Sha256::fill(0xCC);

    let cold_get = lookup
        .get(ProtoGetRequest {
            key: Bytes::copy_from_slice(source.alpha.as_ref()),
            tip: source.latest_location.as_u64() + 1,
            min_sequence_number: Some(u64::MAX),
            ..Default::default()
        })
        .await
        .expect_err("cold unordered get must enforce the sequence minimum");
    let cold_many = lookup
        .get_many(ProtoGetManyRequest {
            keys: vec![
                Bytes::copy_from_slice(source.alpha.as_ref()),
                Bytes::copy_from_slice(missing.as_ref()),
            ],
            tip: source.latest_location.as_u64() + 1,
            min_sequence_number: Some(u64::MAX),
            ..Default::default()
        })
        .await
        .expect_err("cold unordered get_many must enforce the sequence minimum");
    let cold_current = current
        .current_operation_range(
            ProtoGetCurrentOperationRangeRequest {
                tip: source.latest_location.as_u64() + 1,
                start_location: 0,
                max_locations: source.operations.len() as u32,
                min_sequence_number: Some(u64::MAX),
                ..Default::default()
            },
            &source.root,
        )
        .await
        .expect_err("cold unordered current range must enforce the sequence minimum");
    assert_eq!(cold_get.code, ErrorCode::Aborted);
    assert_eq!(cold_many.code, ErrorCode::Aborted);
    assert!(
        matches!(cold_current, QmdbError::Client(ref error) if error.rpc_code() == Some(ErrorCode::Aborted))
    );

    for min_sequence_number in [None, Some(0)] {
        lookup
            .get(ProtoGetRequest {
                key: Bytes::copy_from_slice(source.alpha.as_ref()),
                tip: source.latest_location.as_u64(),
                min_sequence_number,
                ..Default::default()
            })
            .await
            .expect("unordered get at available sequence");
        lookup
            .get_many(ProtoGetManyRequest {
                keys: vec![
                    Bytes::copy_from_slice(source.alpha.as_ref()),
                    Bytes::copy_from_slice(missing.as_ref()),
                ],
                tip: source.latest_location.as_u64(),
                min_sequence_number,
                ..Default::default()
            })
            .await
            .expect("unordered get_many at available sequence");
        let _ = current
            .current_operation_range(
                ProtoGetCurrentOperationRangeRequest {
                    tip: source.latest_location.as_u64(),
                    start_location: 0,
                    max_locations: source.operations.len() as u32,
                    min_sequence_number,
                    ..Default::default()
                },
                &source.root,
            )
            .await
            .expect("unordered current range at available sequence");
    }

    lookup
        .get(ProtoGetRequest {
            key: Bytes::copy_from_slice(source.alpha.as_ref()),
            tip: source.latest_location.as_u64(),
            min_sequence_number: Some(u64::MAX),
            ..Default::default()
        })
        .await
        .expect("cached unordered get uses the publication floor");
    lookup
        .get_many(ProtoGetManyRequest {
            keys: vec![
                Bytes::copy_from_slice(source.alpha.as_ref()),
                Bytes::copy_from_slice(missing.as_ref()),
            ],
            tip: source.latest_location.as_u64(),
            min_sequence_number: Some(u64::MAX),
            ..Default::default()
        })
        .await
        .expect("cached unordered get_many uses the publication floor");
    let _ = current
        .current_operation_range(
            ProtoGetCurrentOperationRangeRequest {
                tip: source.latest_location.as_u64(),
                start_location: 0,
                max_locations: source.operations.len() as u32,
                min_sequence_number: Some(u64::MAX),
                ..Default::default()
            },
            &source.root,
        )
        .await
        .expect("cached unordered current range uses the publication floor");
}

/// The connect client verifies a current proof of key 257 at tips 511 and 513. Commit 511 is the
/// last operation of bitmap chunk 1, and the empty second batch clears its bit.
async fn aligned_commit_boundary<F: commonware_storage::merkle::Graftable + PartialEq>(
    case_name: &'static str,
) where
    F::PendingChunk<Digest>: 'static,
{
    type Operation<F> = UnorderedQmdbOperation<F, Digest, Vec<u8>>;
    type Db<F> = LocalCurrentUnorderedDb<
        F,
        cw_tokio::Context,
        Digest,
        Vec<u8>,
        Sha256,
        TwoCap,
        N,
        commonware_parallel::Sequential,
    >;
    fn key(index: u16) -> Digest {
        let mut key = Sha256::fill(0);
        key.0[..2].copy_from_slice(&index.to_be_bytes());
        key
    }
    let snapshots = tokio::task::spawn_blocking(move || {
        cw_tokio::Runner::default().start(|context| async move {
            use commonware_runtime::{buffer::paged::CacheRef, Supervisor as _};
            let cache = CacheRef::new(NZU16!(64), NZUsize!(8));
            let cfg = common::current_variable_config(
                case_name,
                cache,
                ((), ((0..=MAX_OPERATION_SIZE).into(), ())),
                NZU64!(8),
            );
            let mut db = Db::<F>::init(context.child(case_name), cfg, None)
                .await
                .expect("source init");
            let mut publications =
                vec![Publication::initial(&db).expect("initial publication must be readable")];
            let mut snapshots = Vec::new();
            for round in 0..2 {
                let mut batch = db.new_batch();
                if round == 0 {
                    // Fresh writes plus one floor move and the commit fill two bitmap chunks
                    for index in 1u16..=509 {
                        batch = batch.write(key(index), Some(index.to_be_bytes().to_vec()));
                    }
                }
                let batch = batch.merkleize(&db).await.expect("source merkleize");
                publications.push(
                    Publication::from_batch(&batch, &db).expect("publication must be readable"),
                );
                db = db.apply_batch(batch).await.expect("source apply");
                assert_eq!(*db.bounds().end, if round == 0 { 512 } else { 514 });
                let (_, operations): (_, Vec<Operation<F>>) = db
                    .ops_historical_proof(
                        db.bounds().end,
                        Location::new(0),
                        NonZeroU64::new(*db.bounds().end).unwrap(),
                    )
                    .await
                    .expect("source operations");

                assert!(matches!(
                    operations.last(),
                    Some(Operation::Commit(_, floor)) if floor.as_u64() == round + 2
                ));

                // The empty second batch moves an early key and clears commit 511 in chunk 1
                let (proof, proof_ops, chunks) = db
                    .range_proof(Location::new(257), NZU64!(1))
                    .await
                    .expect("source current proof");
                assert!(proof.verify::<Sha256, _, N>(
                    Location::new(257),
                    &proof_ops,
                    &chunks,
                    &db.root(),
                ));
                assert_eq!(chunks[0][N - 1] & 0x80 != 0, round == 0);
                snapshots.push((operations, std::mem::take(&mut publications), db.root()));
            }
            db.destroy().await.expect("destroy source");
            snapshots
        })
    })
    .await
    .expect("join source");

    let store = common::local_store_client().await;
    let prefixed = store.unprefixed();
    let op_cfg = ((), ((0..=MAX_OPERATION_SIZE).into(), ()));
    let (server, url) =
        common::spawn_connect_service(exoware_qmdb::service::server::unordered_stack::<
            F,
            Sha256,
            Digest,
            Vec<u8>,
            N,
            commonware_storage::qmdb::value::VariableEncoding<Vec<u8>>,
        >(prefixed.clone(), op_cfg, ()))
        .await;
    let connect_client =
        exoware_qmdb::service::client::Unordered::<_, F, Sha256, Digest, Vec<u8>, N>::plaintext(
            &url, op_cfg,
        );
    for (operations, publications, root) in snapshots {
        // Round-trip each snapshot's publications through their encoding before uploading.
        let decoded = publications
            .iter()
            .map(|publication| common::round_trip_publication(publication, op_cfg))
            .collect::<Vec<_>>();
        common::commit_publications(&prefixed, &decoded)
            .await
            .expect("upload must succeed");
        let proof = connect_client
            .get(
                Location::new(operations.len() as u64 - 1),
                &key(257),
                None,
                &root,
            )
            .await
            .expect("current proof after aligned commit boundary");
        assert_eq!(proof.location, Location::new(257));
        assert_eq!(proof.operation, operations[257]);
    }
    server.abort();
}

#[tokio::test]
async fn test_current_unordered_variable_fixed_keys_variable_values_mmr_aligned_commit_boundary() {
    aligned_commit_boundary::<mmr::Family>(
        "current_unordered_variable_fixed_keys_variable_values_mmr_aligned_commit_boundary",
    )
    .await;
}

#[tokio::test]
async fn test_current_unordered_variable_fixed_keys_variable_values_mmb_aligned_commit_boundary() {
    aligned_commit_boundary::<mmb::Family>(
        "current_unordered_variable_fixed_keys_variable_values_mmb_aligned_commit_boundary",
    )
    .await;
}

/// Key proofs and one-operation range proofs verify at the last two tips of a source that prunes at
/// its sync boundary after every batch. The source writes `key_count` keys, applies `empty_batches`
/// empty batches that each raise the inactivity floor, and then writes `appended_keys` more keys.
/// The proofs cover the latest update of each of keys 255, 256, 257, and 512 that the first batch
/// wrote. The older tip's proofs still verify after the newer tip's watermark is published.
async fn current_boundary_nodes<F: commonware_storage::merkle::Graftable + PartialEq>(
    case_name: &'static str,
    key_count: u16,
    empty_batches: u64,
    appended_keys: u16,
) where
    F::PendingChunk<Digest>: 'static,
{
    type Operation<F> = UnorderedQmdbOperation<F, Digest, Vec<u8>>;
    type Db<F> = LocalCurrentUnorderedDb<
        F,
        cw_tokio::Context,
        Digest,
        Vec<u8>,
        Sha256,
        TwoCap,
        N,
        commonware_parallel::Sequential,
    >;
    fn key(index: u16) -> Digest {
        let mut key = Sha256::fill(0);
        key.0[..2].copy_from_slice(&index.to_be_bytes());
        key
    }
    let snapshots = tokio::task::spawn_blocking(move || {
        cw_tokio::Runner::default().start(|context| async move {
            use commonware_runtime::{buffer::paged::CacheRef, Supervisor as _};
            let cache = CacheRef::new(NZU16!(64), NZUsize!(8));
            let cfg = common::current_variable_config(
                case_name,
                cache,
                ((), ((0..=MAX_OPERATION_SIZE).into(), ())),
                NZU64!(8),
            );
            let mut db = Db::<F>::init(context.child(case_name), cfg, None)
                .await
                .expect("source init");
            let initial = Publication::initial(&db).expect("initial publication must be readable");
            let mut operations = initial.operations.to_vec();
            let mut publications = vec![initial];
            let mut snapshots = Vec::new();
            for round in 0..=empty_batches + 1 {
                let mut batch = db.new_batch();
                if round == 0 {
                    for index in 1..=key_count {
                        batch = batch.write(key(index), Some(index.to_be_bytes().to_vec()));
                    }
                } else if round == empty_batches + 1 {
                    for index in key_count + 1..=key_count + appended_keys {
                        batch = batch.write(key(index), Some(index.to_be_bytes().to_vec()));
                    }
                }
                let batch = batch.merkleize(&db).await.expect("source merkleize");
                let publication =
                    Publication::from_batch(&batch, &db).expect("publication must be readable");
                operations.extend(publication.operations.iter().cloned());
                publications.push(publication);
                db = db.apply_batch(batch).await.expect("source apply");

                // Prune the source at its sync boundary every round. The next batch's publication
                // records this prune in its `pruned_chunks` count.
                let prune_boundary = db.sync_boundary();
                db = db.prune(prune_boundary).await.expect("source prune");
                if round < empty_batches {
                    continue;
                }

                // Snapshot the last two tips. Each must first show the expected log length and
                // commit floor, and its last publication must record the expected `pruned_chunks`.
                assert_eq!(
                    operations.len() as u64,
                    u64::from(key_count)
                        + 3
                        + 2 * round
                        + if round > empty_batches {
                            u64::from(appended_keys)
                        } else {
                            0
                        }
                );
                assert!(matches!(
                    operations.last(),
                    Some(Operation::Commit(_, floor)) if floor.as_u64() == round + 2
                ));
                assert_eq!(
                    publications
                        .last()
                        .expect("source publications must not be empty")
                        .pruned_chunks,
                    (round + 1) / (N as u64 * 8)
                );

                // Keys straddling chunk boundaries exercise mixed ancestors and delayed parent creation
                let queries = [255, 256, 257, 512]
                    .into_iter()
                    .filter(|index| *index <= key_count)
                    .map(|index| {
                        let location = operations
                            .iter()
                            .rposition(|operation| {
                                matches!(
                                    operation,
                                    Operation::Update(update) if update.0 == key(index)
                                )
                            })
                            .expect("source key location");
                        (index, Location::new(location as u64))
                    })
                    .collect::<Vec<_>>();
                for (_, location) in &queries {
                    let (proof, proof_ops, chunks) = db
                        .range_proof(*location, NZU64!(1))
                        .await
                        .expect("source current proof");
                    assert!(proof.verify::<Sha256, _, N>(
                        *location,
                        &proof_ops,
                        &chunks,
                        &db.root(),
                    ));
                }

                snapshots.push((
                    operations.clone(),
                    std::mem::take(&mut publications),
                    db.root(),
                    queries,
                ));
            }
            db.destroy().await.expect("destroy source");
            snapshots
        })
    })
    .await
    .expect("join source");

    let store = common::local_store_client().await;
    let prefixed = store.unprefixed();
    let op_cfg = ((), ((0..=MAX_OPERATION_SIZE).into(), ()));
    let (server, url) =
        common::spawn_connect_service(exoware_qmdb::service::server::unordered_stack::<
            F,
            Sha256,
            Digest,
            Vec<u8>,
            N,
            commonware_storage::qmdb::value::VariableEncoding<Vec<u8>>,
        >(prefixed.clone(), op_cfg, ()))
        .await;
    let key_client =
        exoware_qmdb::service::client::Unordered::<_, F, Sha256, Digest, Vec<u8>, N>::plaintext(
            &url, op_cfg,
        );
    let range_client =
        CurrentOperationClient::<_, F, Sha256, Operation<F>, N>::plaintext(&url, op_cfg);

    // Upload and query each snapshot in turn, then query the older snapshot again after the newer
    // snapshot's watermark is published. Its proofs must still verify against its own root.
    for (pass, index) in [0, 1, 0].into_iter().enumerate() {
        let (operations, publications, root, queries) = &snapshots[index];
        if pass < 2 {
            common::commit_publications(&prefixed, publications)
                .await
                .expect("upload must succeed");
        }
        let tip = operations.len() as u64 - 1;
        for (key_index, location) in queries {
            let proof = key_client
                .get(Location::new(tip), &key(*key_index), None, root)
                .await
                .expect("current key proof across boundary transition");
            assert_eq!(proof.location, *location);
            assert_eq!(proof.operation, operations[**location as usize]);
            let proof = range_client
                .current_operation_range(
                    ProtoGetCurrentOperationRangeRequest {
                        tip,
                        start_location: **location,
                        max_locations: 1,
                        ..Default::default()
                    },
                    root,
                )
                .await
                .expect("current range proof across boundary transition");
            assert_eq!(proof.operations, operations[**location as usize..][..1]);
        }
    }
    server.abort();
}

#[tokio::test]
async fn test_current_unordered_variable_fixed_keys_variable_values_mmr_pruned_peak() {
    current_boundary_nodes::<mmr::Family>(
        "current_unordered_variable_fixed_keys_variable_values_mmr_pruned_peak",
        500,
        254,
        0,
    )
    .await;
}

#[tokio::test]
async fn test_current_unordered_variable_fixed_keys_variable_values_mmb_pruned_peak() {
    current_boundary_nodes::<mmb::Family>(
        "current_unordered_variable_fixed_keys_variable_values_mmb_pruned_peak",
        500,
        254,
        0,
    )
    .await;
}

#[tokio::test]
async fn test_current_unordered_variable_fixed_keys_variable_values_mmr_pruned_nested_peak() {
    current_boundary_nodes::<mmr::Family>(
        "current_unordered_variable_fixed_keys_variable_values_mmr_pruned_nested_peak",
        1040,
        254,
        0,
    )
    .await;
}

#[tokio::test]
async fn test_current_unordered_variable_fixed_keys_variable_values_mmb_pruned_nested_peak() {
    current_boundary_nodes::<mmb::Family>(
        "current_unordered_variable_fixed_keys_variable_values_mmb_pruned_nested_peak",
        1040,
        254,
        0,
    )
    .await;
}

#[tokio::test]
async fn test_current_unordered_variable_fixed_keys_variable_values_mmb_delayed_parent() {
    current_boundary_nodes::<mmb::Family>(
        "current_unordered_variable_fixed_keys_variable_values_mmb_delayed_parent",
        2400,
        0,
        200,
    )
    .await;
}

#[tokio::test]
async fn test_unordered_connect_omits_missing_and_rejects_duplicate_range_and_stale_root() {
    let store_client = common::local_store_client().await;
    let source = build_current_source_batch().await;
    commit_current_upload(&store_client, &source).await;

    let (_qmdb_server, qmdb_url) = spawn_qmdb_full_server(store_client.unprefixed()).await;

    let missing = Sha256::fill(0xCC);
    let connect_client = key_lookup_client(&qmdb_url);
    let existing = connect_client
        .get_hits(
            source.latest_location,
            &[source.alpha, missing],
            None,
            &source.root,
        )
        .await
        .expect("unordered get_hits with missing key");
    let expected_alpha = latest_operation_for_fixed_key(&source.operations, source.alpha.as_ref());
    assert_eq!(existing.len(), 1);
    assert_eq!(existing[0].location, expected_alpha.0);
    assert_eq!(existing[0].operation, expected_alpha.1);

    let err = key_lookup_rpc_client(&qmdb_url)
        .get_many(ProtoGetManyRequest {
            keys: vec![
                Bytes::copy_from_slice(source.alpha.as_ref()),
                Bytes::copy_from_slice(source.alpha.as_ref()),
            ],
            tip: source.latest_location.as_u64(),
            ..Default::default()
        })
        .await
        .expect_err("duplicate keys should be rejected");
    assert_eq!(err.code, ErrorCode::InvalidArgument);

    let err = ordered_range_rpc_client(&qmdb_url)
        .get_range(ProtoGetRangeRequest {
            start_key: Bytes::copy_from_slice(source.alpha.as_ref()),
            limit: 1,
            tip: source.latest_location.as_u64(),
            ..Default::default()
        })
        .await
        .expect_err("unordered stack should not expose OrderedKeyRangeService");
    assert_eq!(err.code, ErrorCode::Unimplemented);

    let stale_root = Sha256::fill(0xDD);
    let err = connect_client
        .get_hits(source.latest_location, &[source.alpha], None, &stale_root)
        .await
        .expect_err("stale root should be rejected");
    assert!(matches!(
        err,
        QmdbError::ProofVerification {
            kind: exoware_qmdb::ProofKind::KeyValue
        }
    ));
}

#[tokio::test]
async fn test_current_unordered_variable_fixed_keys_variable_values_mmr_get_many_key_binding() {
    use exoware_qmdb::service::proto::qmdb::v1::{
        current_key_lookup_result, CurrentKeyLookupResult, GetManyResponse, GetResponse,
        KeyLookupService, KeyLookupServiceServer,
    };

    #[derive(Clone)]
    struct StaticLookup(GetManyResponse);

    #[allow(refining_impl_trait)]
    impl KeyLookupService for StaticLookup {
        async fn get(
            &self,
            _: connectrpc::RequestContext,
            _: connectrpc::ServiceRequest<'_, ProtoGetRequest>,
        ) -> connectrpc::ServiceResult<GetResponse> {
            Err(connectrpc::ConnectError::unimplemented("unused"))
        }

        async fn get_many(
            &self,
            _: connectrpc::RequestContext,
            _: connectrpc::ServiceRequest<'_, ProtoGetManyRequest>,
        ) -> connectrpc::ServiceResult<GetManyResponse> {
            connectrpc::Response::ok(self.0.clone())
        }
    }

    let store = common::local_store_client().await;
    let source = build_current_source_batch().await;
    commit_current_upload(&store, &source).await;
    let (server, url) = spawn_qmdb_full_server(store.unprefixed()).await;
    let request = ProtoGetManyRequest {
        keys: vec![
            Bytes::copy_from_slice(source.alpha.as_ref()),
            Bytes::copy_from_slice(source.beta.as_ref()),
        ],
        tip: *source.latest_location,
        ..Default::default()
    };
    let response = key_lookup_rpc_client(&url)
        .get_many(request.clone())
        .await
        .unwrap()
        .into_view()
        .to_owned_message();
    server.abort();
    let [alpha, beta] = response.results.as_slice() else {
        panic!("two source hits")
    };
    let miss = CurrentKeyLookupResult {
        result: Some(current_key_lookup_result::Result::Miss(Default::default())),
        ..Default::default()
    };
    for (keys, results, valid) in [
        (request.keys.clone(), vec![beta.clone()], true),
        (
            request.keys.clone(),
            vec![beta.clone(), alpha.clone()],
            false,
        ),
        (
            request.keys.clone(),
            vec![alpha.clone(), alpha.clone()],
            false,
        ),
        (vec![request.keys[0].clone()], vec![beta.clone()], false),
        (request.keys.clone(), vec![miss], false),
        (
            request.keys.clone(),
            vec![CurrentKeyLookupResult::default()],
            false,
        ),
    ] {
        let (server, url) = common::spawn_connect_service(connectrpc::ConnectRpcService::new(
            KeyLookupServiceServer::new(StaticLookup(GetManyResponse {
                results,
                ..Default::default()
            })),
        ))
        .await;
        let result = key_lookup_rpc_verifier(&url)
            .get_many(
                ProtoGetManyRequest {
                    keys,
                    ..request.clone()
                },
                &source.root,
            )
            .await;
        server.abort();
        if valid {
            let hits = result.expect("unordered omissions are allowed");
            assert_eq!(hits.len(), 1);
            assert!(
                matches!(&hits[0].operation, FixedKeyOperation::Update(update) if update.0 == source.beta)
            );
        } else {
            assert!(matches!(
                result,
                Err(QmdbError::ProofVerification { .. } | QmdbError::CorruptData(_))
            ));
        }
    }
}

#[tokio::test]
async fn test_unordered_connect_subscribe_emits_verifiable_range_proof() {
    let store_client = common::local_store_client().await;
    let source = build_any_source_batch().await;
    assert!(
        *source.inactivity_floor > 0,
        "test must not rely on inactivity_floor = 0"
    );
    let (_qmdb_server, qmdb_url) = spawn_qmdb_range_server(store_client.unprefixed()).await;
    let connect_client = operation_log_client(&qmdb_url);

    let mut stream = connect_client
        .subscribe(ProtoSubscribeRequest::default())
        .await
        .expect("subscribe");

    tokio::time::sleep(Duration::from_millis(50)).await;
    commit_upload(&store_client, &source).await;

    let frame: VerifiedSubscribeFrame<Digest, BatchOperation, mmr::Family> = tokio::time::timeout(
        Duration::from_secs(5),
        stream.message_with_root(common::trusted_root(source.root)),
    )
    .await
    .expect("timeout")
    .expect("stream result")
    .expect("stream frame");

    assert!(frame.resume_sequence_number > 0);
    let expected: Vec<(Location<mmr::Family>, BatchOperation)> = source
        .operations
        .iter()
        .enumerate()
        .map(|(i, op)| (Location::new(i as u64), op.clone()))
        .collect();
    assert_eq!(frame.operations, expected);
}

#[tokio::test]
async fn test_unordered_mmb_connect_subscribe_emits_verifiable_range_proof() {
    let store_client = common::local_store_client().await;
    let source = build_mmb_any_source_batch().await;
    assert!(
        *source.inactivity_floor > 0,
        "test must not rely on inactivity_floor = 0"
    );
    let (_qmdb_server, qmdb_url) = spawn_mmb_qmdb_range_server(store_client.unprefixed()).await;
    let connect_client = mmb_operation_log_client(&qmdb_url);

    let mut stream = connect_client
        .subscribe(ProtoSubscribeRequest::default())
        .await
        .expect("subscribe");

    tokio::time::sleep(Duration::from_millis(50)).await;
    commit_mmb_upload(&store_client, &source).await;

    let frame: VerifiedSubscribeFrame<Digest, MmbBatchOperation, mmb::Family> =
        tokio::time::timeout(
            Duration::from_secs(5),
            stream.message_with_root(common::trusted_root(source.root)),
        )
        .await
        .expect("timeout")
        .expect("stream result")
        .expect("stream frame");

    assert!(frame.resume_sequence_number > 0);
    let expected: Vec<(Location<mmb::Family>, MmbBatchOperation)> = source
        .operations
        .iter()
        .enumerate()
        .map(|(i, op)| (Location::<mmb::Family>::new(i as u64), op.clone()))
        .collect();
    assert_eq!(frame.operations, expected);
}

#[tokio::test]
async fn test_unordered_connect_client_rejects_invalid_streamed_proof() {
    let store_client = common::local_store_client().await;
    let source = build_any_source_batch().await;
    commit_upload(&store_client, &source).await;

    let (_qmdb_server, qmdb_url) = spawn_qmdb_range_server(store_client.unprefixed()).await;
    let rpc = common::operation_log_rpc_client(&qmdb_url);
    let mut raw_stream = rpc
        .subscribe(ProtoSubscribeRequest {
            since_sequence_number: Some(1),
            ..Default::default()
        })
        .await
        .expect("subscribe");
    let raw_response = raw_stream
        .message()
        .await
        .expect("stream result")
        .expect("stream frame")
        .to_owned_message();

    let (_static_server, static_url) =
        common::spawn_static_operation_log_service(common::StaticOperationLogService {
            subscribe_response: common::tamper_subscribe_response(raw_response),
        })
        .await;
    let connect_client = operation_log_client(&static_url);
    let mut stream = connect_client
        .subscribe(ProtoSubscribeRequest::default())
        .await
        .expect("subscribe");

    let err = stream
        .message_with_root(common::trusted_root(source.root))
        .await
        .expect_err("tampered streamed proof should fail");
    assert!(matches!(
        err,
        QmdbError::ProofVerification {
            kind: exoware_qmdb::ProofKind::OperationMulti
        }
    ));
}

/// Store requests `operation` makes.
#[boxed]
async fn store_calls<T>(
    query: &common::CountingQuery,
    operation: impl std::future::Future<Output = Result<T, QmdbError>>,
) -> common::StoreCalls {
    query.take_calls();
    operation.await.unwrap();
    query.take_calls()
}

#[tokio::test]
async fn test_unordered_current_proofs_store_calls() {
    let (query, store_client, servers) = common::counting_store().await;
    let source = build_current_source_batch().await;
    commit_current_upload(&store_client, &source).await;
    // A new client starts with an empty read cache
    let new_client = || async {
        let client =
            exoware_qmdb::adapter::Unordered::<mmr::Family, Sha256, Digest, Vec<u8>, N>::new(
                store_client.unprefixed(),
                fixed_key_op_cfg(),
            );
        client.latest_published_watermark().await.unwrap();
        client
    };
    let client = new_client().await;
    let tip = source.latest_location;

    let calls = |get_many, range, range_many| common::StoreCalls {
        get: 0,
        get_many,
        range,
        range_many,
    };

    // The first proof loads the tip and reads its tail chunks with one RangeMany. Later proofs read
    // only their own rows and nodes.
    assert_eq!(
        store_calls(&query, client.get_proof(tip, &source.alpha, None)).await,
        calls(2, 1, 1),
    );
    assert_eq!(
        store_calls(&query, client.get_proof(tip, &source.alpha, None)).await,
        calls(1, 1, 0),
    );

    // One RangeMany locates every key.
    assert_eq!(
        store_calls(
            &query,
            client.get_hit_proofs(tip, &[source.alpha, source.beta], None),
        )
        .await,
        calls(2, 0, 1),
    );
    assert_eq!(
        store_calls(
            &query,
            client.current_operation_range_proof(tip, tip - 2, NZU32!(2), None),
        )
        .await,
        calls(0, 1, 0),
    );

    // Past the RangeMany cap, two requests locate the keys. A hit on each side of the split
    // keeps its place.
    use commonware_cryptography::Hasher as _;
    let cap = exoware_sdk::limits::MAX_RANGE_MANY_RANGES;
    let mut keys = (0..=cap as u64)
        .map(|index| Sha256::hash(&[&index.to_be_bytes()]))
        .collect::<Vec<_>>();
    keys[0] = source.alpha;
    keys[cap] = source.beta;
    let split = store_calls(&query, async {
        let hits = client.get_hits(tip, &keys, None).await?;
        let found = hits
            .into_iter()
            .map(|hit| (hit.location, hit.operation))
            .collect::<Vec<_>>();
        let expected = [source.alpha, source.beta]
            .map(|key| latest_operation_for_fixed_key(&source.operations, key.as_ref()));
        assert_eq!(found, expected);
        Ok(())
    })
    .await;
    assert_eq!(split, calls(2, 0, 2));

    // A request proving several keys loads a cold tip once
    assert_eq!(
        store_calls(
            &query,
            new_client()
                .await
                .get_hit_proofs(tip, &[source.alpha, source.beta], None),
        )
        .await,
        calls(3, 0, 2),
    );
    for server in servers {
        server.abort();
    }
}

#[tokio::test]
async fn test_unordered_get_many_at_batches_found_operations() {
    let (query, store_client, servers) = common::counting_store().await;
    let source = build_current_source_batch().await;
    commit_current_upload(&store_client, &source).await;
    let client = exoware_qmdb::adapter::Unordered::<mmr::Family, Sha256, Digest, Vec<u8>, N>::new(
        store_client.unprefixed(),
        fixed_key_op_cfg(),
    );
    let tip = source.latest_location;
    client.latest_published_watermark().await.unwrap();

    // One RangeMany finds each key's latest update and one GetMany loads the found operations
    let missing = Sha256::fill(0xC3);
    let calls = store_calls(&query, async {
        let values = client
            .get_many_at(tip, &[source.alpha, missing, source.beta], None)
            .await?
            .into_iter()
            .map(|value| value.and_then(|value| value.value))
            .collect::<Vec<_>>();
        assert_eq!(values, [Some(b"one".to_vec()), None, Some(b"two".to_vec())]);
        Ok(())
    })
    .await;
    assert_eq!(
        calls,
        common::StoreCalls {
            get_many: 1,
            range_many: 1,
            ..Default::default()
        }
    );

    // Past the RangeMany cap, keys split into one RangeMany (and its GetMany) per chunk
    let mut keys = vec![missing; exoware_sdk::limits::MAX_RANGE_MANY_RANGES + 1];
    keys[0] = source.alpha;
    keys[exoware_sdk::limits::MAX_RANGE_MANY_RANGES] = source.beta;
    let calls = store_calls(&query, async {
        let values = client.get_many_at(tip, &keys, None).await?;
        assert_eq!(values.len(), keys.len());
        let found = values
            .iter()
            .enumerate()
            .filter_map(|(index, value)| Some((index, value.as_ref()?.key)))
            .collect::<Vec<_>>();
        assert_eq!(
            found,
            [
                (0, source.alpha),
                (exoware_sdk::limits::MAX_RANGE_MANY_RANGES, source.beta)
            ]
        );
        Ok(())
    })
    .await;
    assert_eq!(
        calls,
        common::StoreCalls {
            range_many: 2,
            get_many: 2,
            ..Default::default()
        }
    );

    // Only found keys count toward an operation batch. 1,025 of these keys are found, one more
    // than a batch holds.
    let mut keys = vec![missing; 2048];
    for key in keys.iter_mut().step_by(2) {
        *key = source.alpha;
    }
    // The 257th found key is in the second frame of the first operation batch, so a lost frame
    // shows.
    keys[512] = source.beta;
    keys.push(source.beta);
    let calls = store_calls(&query, async {
        let values = client.get_many_at(tip, &keys, None).await?;
        assert_eq!(values.len(), keys.len());
        for (key, value) in keys.iter().zip(values) {
            assert_eq!(
                value.as_ref().map(|value| value.key),
                (*key != missing).then_some(*key)
            );
        }
        Ok(())
    })
    .await;
    assert_eq!(
        calls,
        common::StoreCalls {
            range_many: 1,
            get_many: 2,
            ..Default::default()
        }
    );

    // With a cached watermark, an empty lookup sends no requests.
    let calls = store_calls(&query, async {
        assert!(client.get_many_at(tip, &[], None).await?.is_empty());
        Ok(())
    })
    .await;
    assert_eq!(calls, common::StoreCalls::default());
    for server in servers {
        server.abort();
    }
}

#[tokio::test]
async fn test_unordered_concurrent_cold_proofs_load_the_tip_once() {
    let (query, store_client, servers) = common::counting_store().await;
    let source = build_current_source_batch().await;
    commit_current_upload(&store_client, &source).await;
    let client = exoware_qmdb::adapter::Unordered::<mmr::Family, Sha256, Digest, Vec<u8>, N>::new(
        store_client.unprefixed(),
        fixed_key_op_cfg(),
    );
    let tip = source.latest_location;
    client.latest_published_watermark().await.unwrap();

    query.take_calls();
    futures::future::try_join_all((0..4).map(|_| client.get_proof(tip, &source.alpha, None)))
        .await
        .unwrap();
    // One tip batch, then one proof-node batch per request
    assert_eq!(query.take_calls().get_many, 1 + 4);
    for server in servers {
        server.abort();
    }
}
