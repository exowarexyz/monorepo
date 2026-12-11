#![allow(refining_impl_trait)]

#[allow(dead_code)]
mod common;

use bytes::Bytes;
use commonware_codec::Encode;
use commonware_cryptography::{sha256::Digest, Sha256};
use commonware_storage::{
    merkle::{hasher::Hasher as _, mem::Mem, mmb, mmr, Family, Graftable, Location, Position},
    qmdb::{
        any::{
            ordered::{variable::Operation as OrderedOperation, Update as OrderedUpdate},
            unordered::variable::Operation as UnorderedOperation,
        },
        immutable::variable::Operation as ImmutableOperation,
        keyless::variable::Operation as KeylessOperation,
        value::VariableEncoding,
    },
};
use commonware_utils::NZU32;
use connectrpc::{ConnectError, ConnectRpcService, ErrorCode, RequestContext, ServiceRequest};
use exoware_qmdb::{
    adapter::upload::{stage_authenticated_range, stage_watermark, UploadOperation},
    service::{
        client::rpc::OperationLogClient,
        proto::qmdb::v1::{GetOperationRangeRequest, GetOperationsRequest},
    },
    NODE_FAMILY,
};
use exoware_sdk::{
    common::kv::v1::Entry,
    google::rpc::{ErrorInfo, RetryInfo},
    proto::{
        decode_connect_error, with_error_info_detail, with_query_detail, with_retry_info_detail,
        PreferZstdHttpClient,
    },
    query::{
        Detail, GetManyEntry, GetManyFrame, GetManyRequest, GetRequest, GetResponse, RangeFrame,
        RangeManyFrame, RangeManyRequest, RangeManyResult, RangeRequest, ReduceManyFrame,
        ReduceManyRequest, ReduceRequest, ReduceResponse, Service, ServiceServer, TraversalMode,
    },
    PrefixedStoreClient, RetryConfig, StoreClient, StoreKeyPrefix, StoreWriteBatch,
};
use futures::future::FutureExt as _;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    sync::{Notify, Semaphore},
    task::JoinHandle,
};

type Operation = KeylessOperation<mmr::Family, Vec<u8>>;
type OrderedOp = OrderedOperation<mmr::Family, Vec<u8>, Vec<u8>>;
type UnorderedOp = UnorderedOperation<mmr::Family, Vec<u8>, Vec<u8>>;
type ImmutableOp = ImmutableOperation<mmr::Family, Vec<u8>, Vec<u8>>;
type Keyless = exoware_qmdb::adapter::Keyless<mmr::Family, Sha256, Vec<u8>>;
type Ordered = exoware_qmdb::adapter::Ordered<mmr::Family, Sha256, Vec<u8>, Vec<u8>, 32>;
type Unordered = exoware_qmdb::adapter::Unordered<mmr::Family, Sha256, Vec<u8>, Vec<u8>, 32>;
type Immutable = exoware_qmdb::adapter::Immutable<mmr::Family, Sha256, Vec<u8>, Vec<u8>>;
type ProofClient = OperationLogClient<PreferZstdHttpClient, mmr::Family, Sha256, Operation>;

#[tokio::test]
async fn range_calls_wake_the_store_waiter() {
    let fixture = Fixture::new().await;
    let mut waiter = Box::pin(
        fixture
            .store
            .wait_for_calls(1, |call| matches!(call, Call::Range(_))),
    );
    assert!(futures::poll!(&mut waiter).is_pending());

    fixture
        .prefixed(&[])
        .create_session()
        .range(&Bytes::from_static(b"a"), &Bytes::from_static(b"z"), 1)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), waiter)
        .await
        .expect("Range must notify its waiting observer");
}

#[derive(Clone, Debug)]
enum Call {
    Get(GetRequest),
    GetMany(GetManyRequest),
    Range(RangeRequest),
    RangeMany(RangeManyRequest),
}

#[derive(Default)]
struct State {
    rows: BTreeMap<Vec<u8>, Bytes>,
    calls: Vec<Call>,
    get_sequence: u64,
    batch_sequences: Vec<u64>,
    publication_sequence: u64,
    range_sequence: u64,
    batch_error: Option<ConnectError>,
    batch_gate: Option<Arc<Gate>>,
    range_gate: Option<Arc<Gate>>,
}

struct Gate {
    entered: Semaphore,
    release: Semaphore,
}

impl Gate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            entered: Semaphore::new(0),
            release: Semaphore::new(0),
        })
    }

    async fn hold(&self) {
        self.entered.add_permits(1);
        self.release.acquire().await.unwrap().forget();
    }

    async fn wait(&self) {
        tokio::time::timeout(Duration::from_secs(5), self.entered.acquire())
            .await
            .expect("request reached gate")
            .unwrap()
            .forget();
    }

    fn open(&self) {
        self.release.add_permits(1);
    }
}

#[derive(Clone, Default)]
struct Store {
    state: Arc<Mutex<State>>,
    changed: Arc<Notify>,
}

impl Store {
    fn calls(&self) -> Vec<Call> {
        self.state.lock().unwrap().calls.clone()
    }

    async fn wait_for_calls(&self, count: usize, predicate: impl Fn(&Call) -> bool) {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let changed = self.changed.notified();
                if self.calls().iter().filter(|call| predicate(call)).count() >= count {
                    return;
                }
                changed.await;
            }
        })
        .await
        .expect("expected Store calls arrived");
    }
}

impl Service for Store {
    async fn get(
        &self,
        _: RequestContext,
        request: ServiceRequest<'_, GetRequest>,
    ) -> connectrpc::ServiceResult<GetResponse> {
        let request = request.to_owned_message();
        let mut state = self.state.lock().unwrap();
        state.calls.push(Call::Get(request.clone()));
        self.changed.notify_one();
        require_floor(request.min_sequence_number, state.get_sequence)?;
        connectrpc::Response::ok(GetResponse {
            value: state.rows.get(&request.key[..]).cloned(),
            detail: detail(state.get_sequence).into(),
            ..Default::default()
        })
    }

    async fn get_many(
        &self,
        _: RequestContext,
        request: ServiceRequest<'_, GetManyRequest>,
    ) -> connectrpc::ServiceResult<connectrpc::ServiceStream<GetManyFrame>> {
        let request = request.to_owned_message();
        let (gate, results, sequences, error) = {
            let mut state = self.state.lock().unwrap();
            state.calls.push(Call::GetMany(request.clone()));
            self.changed.notify_one();
            let results = request
                .keys
                .iter()
                .rev()
                .map(|key| GetManyEntry {
                    key: key.clone(),
                    value: state.rows.get(&key[..]).cloned(),
                    ..Default::default()
                })
                .collect::<Vec<_>>();
            let sequences = if state.batch_sequences.is_empty() {
                vec![0]
            } else {
                state.batch_sequences.clone()
            };
            (
                state.batch_gate.take(),
                results,
                sequences,
                state.batch_error.clone(),
            )
        };
        if let Some(gate) = gate {
            gate.hold().await;
        }
        let mut frames = Vec::new();
        let mut results = results;
        for sequence in sequences {
            if let Err(error) = require_floor(request.min_sequence_number, sequence) {
                frames.push(Err(error));
                break;
            }
            frames.push(Ok(GetManyFrame {
                results: std::mem::take(&mut results),
                detail: detail(sequence).into(),
                ..Default::default()
            }));
        }
        if let Some(error) = error {
            frames.push(Err(error));
        }
        Ok(connectrpc::Response::stream(futures::stream::iter(frames)))
    }

    async fn range(
        &self,
        _: RequestContext,
        request: ServiceRequest<'_, RangeRequest>,
    ) -> connectrpc::ServiceResult<connectrpc::ServiceStream<RangeFrame>> {
        let request = request.to_owned_message();
        let (gate, results, sequence) = {
            let mut state = self.state.lock().unwrap();
            state.calls.push(Call::Range(request.clone()));
            self.changed.notify_one();
            let rows = rows_in(
                &state.rows,
                &request.start,
                &request.end,
                request.limit,
                request.mode == TraversalMode::Reverse,
            );
            let (gate, sequence) = if request.mode == TraversalMode::Reverse {
                (None, state.publication_sequence)
            } else {
                (state.range_gate.take(), state.range_sequence)
            };
            (gate, rows, sequence)
        };
        if let Some(gate) = gate {
            gate.hold().await;
        }
        require_floor(request.min_sequence_number, sequence)?;
        Ok(connectrpc::Response::stream(futures::stream::iter([Ok(
            RangeFrame {
                results,
                detail: detail(sequence).into(),
                ..Default::default()
            },
        )])))
    }

    async fn reduce(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, ReduceRequest>,
    ) -> connectrpc::ServiceResult<connectrpc::ServiceStream<ReduceResponse>> {
        panic!("operation proofs must not reduce Store rows")
    }

    // Serves the update-index lookups of `get_many_at`, at the publication's sequence like the
    // reverse lookups they replace.
    async fn range_many(
        &self,
        _: RequestContext,
        request: ServiceRequest<'_, RangeManyRequest>,
    ) -> connectrpc::ServiceResult<connectrpc::ServiceStream<RangeManyFrame>> {
        let request = request.to_owned_message();
        let (results, sequence) = {
            let mut state = self.state.lock().unwrap();
            state.calls.push(Call::RangeMany(request.clone()));
            self.changed.notify_one();
            let results = request
                .ranges
                .iter()
                .enumerate()
                .map(|(index, range)| RangeManyResult {
                    range_index: index as u32,
                    entries: rows_in(
                        &state.rows,
                        &range.start,
                        &range.end,
                        range.limit,
                        range.mode == TraversalMode::Reverse,
                    ),
                    ..Default::default()
                })
                .collect();
            (results, state.publication_sequence)
        };
        require_floor(request.min_sequence_number, sequence)?;
        Ok(connectrpc::Response::stream(futures::stream::iter([Ok(
            RangeManyFrame {
                results,
                detail: detail(sequence).into(),
                ..Default::default()
            },
        )])))
    }

    async fn reduce_many(
        &self,
        _: RequestContext,
        _request: ServiceRequest<'_, ReduceManyRequest>,
    ) -> connectrpc::ServiceResult<connectrpc::ServiceStream<ReduceManyFrame>> {
        Err(ConnectError::unimplemented("qmdb never sends ReduceMany"))
    }
}

/// Rows in `[start, end]`, an empty `end` being unbounded, in traversal order.
fn rows_in(
    rows: &BTreeMap<Vec<u8>, Bytes>,
    start: &[u8],
    end: &[u8],
    limit: Option<u32>,
    reverse: bool,
) -> Vec<Entry> {
    let mut entries = rows
        .iter()
        .filter(|(key, _)| key.as_slice() >= start && (end.is_empty() || key.as_slice() <= end))
        .map(|(key, value)| Entry {
            key: Bytes::copy_from_slice(key),
            value: value.clone(),
            ..Default::default()
        })
        .collect::<Vec<_>>();
    if reverse {
        entries.reverse();
    }
    entries.truncate(limit.unwrap_or(u32::MAX) as usize);
    entries
}

fn detail(sequence_number: u64) -> Detail {
    Detail {
        sequence_number,
        ..Default::default()
    }
}

fn require_floor(floor: Option<u64>, sequence: u64) -> Result<(), ConnectError> {
    if sequence < floor.unwrap_or_default() {
        return Err(with_query_detail(
            ConnectError::new(ErrorCode::Aborted, "replica is behind the requested floor"),
            detail(sequence),
        ));
    }
    Ok(())
}

fn key(family: u8, location: u64) -> Vec<u8> {
    let mut key = vec![family];
    key.extend(location.to_be_bytes());
    key
}

fn operations() -> Vec<Operation> {
    (0..15)
        .map(|index| {
            if index == 3 || index == 14 {
                Operation::Commit(None, Location::new(0))
            } else {
                Operation::Append(vec![index])
            }
        })
        .collect()
}

fn request(tip: u64, start_location: u64, max_locations: u32) -> GetOperationRangeRequest {
    GetOperationRangeRequest {
        tip,
        start_location,
        max_locations,
        ..Default::default()
    }
}

fn proof_client(url: &str) -> ProofClient {
    ProofClient::plaintext(url, ((0..=10000).into(), ()))
}

struct Fixture {
    store: Store,
    client: StoreClient,
    servers: Vec<JoinHandle<()>>,
}

impl Fixture {
    async fn new() -> Self {
        let store = Store::default();
        let (server, url) = common::spawn_connect_service(
            ConnectRpcService::new(ServiceServer::new(store.clone()))
                .with_compression(exoware_sdk::connect_compression_registry()),
        )
        .await;
        let client = StoreClient::builder()
            .url(&url)
            .retry_config(RetryConfig::disabled())
            .build()
            .unwrap();
        Self {
            store,
            client,
            servers: vec![server],
        }
    }

    fn prefixed(&self, prefix: &[u8]) -> PrefixedStoreClient {
        self.client
            .prefixed(StoreKeyPrefix::new(Bytes::copy_from_slice(prefix)).unwrap())
    }

    fn stage<Op: UploadOperation<mmr::Family>>(
        &self,
        client: &PrefixedStoreClient,
        operations: &[Op],
        cfg: &Op::Cfg,
    ) -> Digest {
        let (root, prepared) = common::prepare_operations::<mmr::Family, Op>(operations, cfg);
        let mut batch = StoreWriteBatch::new();
        stage_authenticated_range(client, prepared, &mut batch).unwrap();
        stage_watermark(
            client,
            Location::<mmr::Family>::new(operations.len() as u64 - 1),
            &mut batch,
        )
        .unwrap();
        self.store.state.lock().unwrap().rows.extend(
            batch
                .entries()
                .iter()
                .map(|(key, value)| (key.to_vec(), value.clone())),
        );
        root
    }

    async fn keyless(&mut self, store: PrefixedStoreClient) -> String {
        let (server, url) = common::spawn_connect_service(
            exoware_qmdb::service::server::keyless_operation_log_stack::<
                mmr::Family,
                Sha256,
                Vec<u8>,
                VariableEncoding<Vec<u8>>,
            >(store, ((0..=10000).into(), ())),
        )
        .await;
        self.servers.push(server);
        url
    }

    async fn unordered(
        &mut self,
        store: PrefixedStoreClient,
        cfg: <UnorderedOp as commonware_codec::Read>::Cfg,
    ) -> String {
        let (server, url) = common::spawn_connect_service(
            exoware_qmdb::service::server::unordered_operation_log_stack::<
                mmr::Family,
                Sha256,
                Vec<u8>,
                Vec<u8>,
                32,
                VariableEncoding<Vec<u8>>,
            >(store, cfg),
        )
        .await;
        self.servers.push(server);
        url
    }

    async fn ordered(&mut self, store: PrefixedStoreClient) -> String {
        let (server, url) = common::spawn_connect_service(
            exoware_qmdb::service::server::ordered_operation_log_stack::<
                mmr::Family,
                Sha256,
                Vec<u8>,
                Vec<u8>,
                32,
                VariableEncoding<Vec<u8>>,
            >(store, ordered_cfg(), key_cfg()),
        )
        .await;
        self.servers.push(server);
        url
    }

    async fn immutable(&mut self, store: PrefixedStoreClient) -> String {
        let (server, url) = common::spawn_connect_service(
            exoware_qmdb::service::server::immutable_operation_log_stack::<
                mmr::Family,
                Sha256,
                Vec<u8>,
                Vec<u8>,
                VariableEncoding<Vec<u8>>,
            >(store, immutable_cfg()),
        )
        .await;
        self.servers.push(server);
        url
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        for server in &self.servers {
            server.abort();
        }
    }
}

fn boundary_batch(calls: &[Call], _tip: u64) -> &GetManyRequest {
    let batches = calls
        .iter()
        .filter_map(|call| match call {
            Call::GetMany(batch) => Some(batch),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(batches.len(), 1, "proof rows must use one batch");
    let batch = batches[0];
    let unique = batch.keys.iter().collect::<BTreeSet<_>>();
    assert_eq!(
        unique.len(),
        batch.keys.len(),
        "batch keys must be deduplicated"
    );
    batch
}

fn publication_range(calls: &[Call]) -> &RangeRequest {
    let ranges = calls
        .iter()
        .filter_map(|call| match call {
            Call::Range(range) if range.mode == TraversalMode::Reverse => Some(range),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(ranges.len(), 1, "publication must use one reverse range");
    assert_eq!(ranges[0].limit, Some(1));
    ranges[0]
}

fn operation_range(calls: &[Call]) -> &RangeRequest {
    let ranges = calls
        .iter()
        .filter_map(|call| match call {
            Call::Range(range) if range.mode == TraversalMode::Forward => Some(range),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(ranges.len(), 1, "operations must use one forward range");
    ranges[0]
}

#[derive(Clone, Copy, Debug)]
enum HistoricalVariant {
    Ordered,
    Immutable,
}

fn ordered_cfg() -> <OrderedOp as commonware_codec::Read>::Cfg {
    (((0..=10000).into(), ()), ((0..=10000).into(), ()))
}

fn immutable_cfg() -> <ImmutableOp as commonware_codec::Read>::Cfg {
    (((0..=10000).into(), ()), ((0..=10000).into(), ()))
}

fn key_cfg() -> <Vec<u8> as commonware_codec::Read>::Cfg {
    ((0..=10000).into(), ())
}

fn ordered_operations() -> Vec<OrderedOp> {
    (0..15)
        .map(|index| match index {
            0 => OrderedOp::Commit(None, Location::new(0)),
            14 => OrderedOp::Commit(None, Location::new(4)),
            _ => OrderedOp::Update(OrderedUpdate {
                key: vec![index],
                value: vec![index + 32],
                next_key: vec![index + 1],
            }),
        })
        .collect()
}

fn immutable_operations() -> Vec<ImmutableOp> {
    (0..15)
        .map(|index| {
            if index == 14 {
                ImmutableOp::Commit(None, Location::new(4))
            } else {
                ImmutableOp::Set(vec![index], vec![index + 32])
            }
        })
        .collect()
}

fn stage_variant(
    fixture: &Fixture,
    store: &PrefixedStoreClient,
    variant: HistoricalVariant,
) -> Digest {
    match variant {
        HistoricalVariant::Ordered => fixture.stage(store, &ordered_operations(), &ordered_cfg()),
        HistoricalVariant::Immutable => {
            fixture.stage(store, &immutable_operations(), &immutable_cfg())
        }
    }
}

async fn serve_variant(
    fixture: &mut Fixture,
    store: PrefixedStoreClient,
    variant: HistoricalVariant,
) -> String {
    match variant {
        HistoricalVariant::Ordered => fixture.ordered(store).await,
        HistoricalVariant::Immutable => fixture.immutable(store).await,
    }
}

async fn verify_variant_range(
    variant: HistoricalVariant,
    url: &str,
    query: GetOperationRangeRequest,
    root: &Digest,
) {
    let start = query.start_location as usize;
    let end = (start + query.max_locations as usize).min(query.tip as usize + 1);
    match variant {
        HistoricalVariant::Ordered => {
            let proof = OperationLogClient::<_, mmr::Family, Sha256, OrderedOp>::plaintext(
                url,
                ordered_cfg(),
            )
            .operation_range(query, root)
            .await
            .unwrap();
            assert_eq!(proof.operations, ordered_operations()[start..end]);
        }
        HistoricalVariant::Immutable => {
            let proof = OperationLogClient::<_, mmr::Family, Sha256, ImmutableOp>::plaintext(
                url,
                immutable_cfg(),
            )
            .operation_range(query, root)
            .await
            .unwrap();
            assert_eq!(proof.operations, immutable_operations()[start..end]);
        }
    }
}

#[tokio::test]
async fn boundary_singletons_batch_nodes_and_preserve_response_floors() {
    for (floor, publication, batches) in [(0, 0, vec![0]), (17, 23, vec![31, 47])] {
        let mut fixture = Fixture::new().await;
        let store = fixture.prefixed(&[]);
        let operations = operations();
        let root = fixture.stage(&store, &operations, &((0..=10000).into(), ()));
        {
            let mut state = fixture.store.state.lock().unwrap();
            state.publication_sequence = publication;
            state.batch_sequences = batches;
        }
        let url = fixture.keyless(store).await;
        let mut query = request(14, 14, 1);
        query.min_sequence_number = Some(floor);
        let proof = proof_client(&url)
            .operation_range(query, &root)
            .await
            .unwrap();
        assert_eq!(proof.operations, operations[14..]);
        let calls = fixture.store.calls();
        let batch = boundary_batch(&calls, 14);
        assert_eq!(
            batch
                .keys
                .iter()
                .filter(|key| key.as_ref() == self::key(4, 14))
                .count(),
            1
        );
        let publication_request = publication_range(&calls);
        assert_eq!(publication_request.min_sequence_number, Some(floor));
        assert_eq!(batch.min_sequence_number, Some(publication));
    }
}

#[tokio::test]
async fn historical_commit_uses_cached_greater_publication() {
    let mut fixture = Fixture::new().await;
    let store = fixture.prefixed(&[]);
    let operations = operations();
    fixture.stage(&store, &operations, &((0..=10000).into(), ()));
    let (root, _) = common::prepare_operations::<mmr::Family, Operation>(
        &operations[..4],
        &((0..=10000).into(), ()),
    );
    let url = fixture.keyless(store).await;
    let proof = proof_client(&url)
        .operation_range(request(3, 1, 1), &root)
        .await
        .unwrap();
    assert_eq!(proof.operations, operations[1..2]);
    let calls = fixture.store.calls();
    assert_eq!(calls.len(), 2);
    publication_range(&calls);
    boundary_batch(&calls, 3);
}

#[tokio::test]
async fn unpublished_tip_precedes_bad_ranges_and_corrupt_rows_including_zero() {
    for tip in [0, 14] {
        let mut fixture = Fixture::new().await;
        let store = fixture.prefixed(&[]);
        fixture
            .store
            .state
            .lock()
            .unwrap()
            .rows
            .insert(key(4, tip), Bytes::from_static(b"corrupt"));
        let url = fixture.keyless(store).await;
        for start in [tip + 1, 0] {
            let error = common::operation_log_rpc_client(&url)
                .get_operation_range(request(tip, start, 1))
                .await
                .unwrap_err();
            assert_eq!(error.code, ErrorCode::OutOfRange);
            assert!(error.message.unwrap().contains("watermark"));
        }
        assert!(fixture
            .store
            .calls()
            .iter()
            .all(|call| !matches!(call, Call::GetMany(_))));
    }

    let mut fixture = Fixture::new().await;
    let store = fixture.prefixed(&[]);
    let operations = vec![Operation::Commit(None, Location::new(0))];
    let root = fixture.stage(&store, &operations, &((0..=10000).into(), ()));
    let url = fixture.keyless(store).await;
    let proof = proof_client(&url)
        .operation_range(request(0, 0, 1), &root)
        .await
        .unwrap();
    assert_eq!(proof.operations, operations);
    boundary_batch(&fixture.store.calls(), 0);
}

#[tokio::test]
async fn operation_scan_overlaps_node_batch_and_preserves_order() {
    assert_operation_scan_overlap(10).await;
}

#[tokio::test]
async fn zero_sequence_publication_allows_parallel_operation_scan() {
    assert_operation_scan_overlap(0).await;
}

async fn assert_operation_scan_overlap(publication: u64) {
    let mut fixture = Fixture::new().await;
    let store = fixture.prefixed(&[]);
    let operations = operations();
    let root = fixture.stage(&store, &operations, &((0..=10000).into(), ()));
    let batch_gate = Gate::new();
    let range_gate = Gate::new();
    {
        let mut state = fixture.store.state.lock().unwrap();
        state.batch_gate = Some(batch_gate.clone());
        state.range_gate = Some(range_gate.clone());
        state.publication_sequence = publication;
        state.batch_sequences = vec![20, 25];
        state.range_sequence = 30;
    }
    let url = fixture.keyless(store).await;
    let query = tokio::spawn(async move {
        proof_client(&url)
            .operation_range(request(14, 2, 9), &root)
            .await
    });
    batch_gate.wait().await;
    range_gate.wait().await;
    assert!(!query.is_finished());
    batch_gate.open();
    range_gate.open();
    let proof = query.await.unwrap().unwrap();
    assert_eq!(proof.operations, operations[2..11]);
    let calls = fixture.store.calls();
    assert_eq!(calls.len(), 3);
    let publication_request = publication_range(&calls);
    assert_eq!(publication_request.min_sequence_number, None);
    let range = operation_range(&calls);
    assert_eq!(range.start.as_ref(), key(4, 2));
    assert_eq!(range.end.as_ref(), key(4, 10));
    assert_eq!(range.min_sequence_number, Some(publication));
    let batch = calls
        .iter()
        .find_map(|call| match call {
            Call::GetMany(batch) => Some(batch),
            _ => None,
        })
        .unwrap();
    assert_eq!(batch.min_sequence_number, Some(publication));
}

#[tokio::test]
async fn cold_singleton_does_not_wait_for_another_proofs_operation_scan() {
    let mut fixture = Fixture::new().await;
    let store = fixture.prefixed(&[]);
    let operations = operations();
    let root = fixture.stage(&store, &operations, &((0..=10000).into(), ()));
    let range_gate = Gate::new();
    fixture.store.state.lock().unwrap().range_gate = Some(range_gate.clone());
    let url = fixture.keyless(store).await;
    let client = proof_client(&url);
    let range_client = client.clone();
    let range =
        tokio::spawn(async move { range_client.operation_range(request(14, 2, 9), &root).await });
    range_gate.wait().await;
    let mut singleton =
        tokio::spawn(async move { client.operation_range(request(14, 14, 1), &root).await });
    fixture
        .store
        .wait_for_calls(2, |call| matches!(call, Call::GetMany(_)))
        .await;
    let result = tokio::time::timeout(Duration::from_secs(1), &mut singleton).await;
    assert!(!range.is_finished());
    range_gate.open();
    let proof = range.await.unwrap().unwrap();
    assert_eq!(proof.operations, operations[2..11]);
    if result.is_err() {
        let _ = singleton.await.unwrap().unwrap();
    }
    let proof = result
        .expect("a singleton must not wait for another proof's operation scan")
        .unwrap()
        .unwrap();
    assert_eq!(proof.operations, operations[14..15]);
}

#[tokio::test]
async fn failed_node_batch_returns_while_operation_scan_is_pending() {
    let mut fixture = Fixture::new().await;
    let store = fixture.prefixed(&[]);
    fixture.stage(&store, &operations(), &((0..=10000).into(), ()));
    let batch_gate = Gate::new();
    let range_gate = Gate::new();
    {
        let mut state = fixture.store.state.lock().unwrap();
        state.batch_gate = Some(batch_gate.clone());
        state.range_gate = Some(range_gate.clone());
        state.publication_sequence = 23;
        state.batch_sequences = vec![19];
        state.range_sequence = 23;
    }
    let url = fixture.keyless(store).await;
    let mut query = tokio::spawn(async move {
        common::operation_log_rpc_client(&url)
            .get_operation_range(request(14, 2, 9))
            .await
    });
    batch_gate.wait().await;
    range_gate.wait().await;
    batch_gate.open();

    let result = tokio::time::timeout(Duration::from_secs(1), &mut query).await;
    query.abort();
    let error = result
        .expect("a failed node batch must not wait for the operation scan")
        .unwrap()
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Aborted);
    assert_eq!(
        decode_connect_error(&error).unwrap().query_detail,
        Some(detail(19))
    );
}

#[tokio::test]
async fn clones_share_publication_roots_and_nodes() {
    let fixture = Fixture::new().await;
    let store = fixture.prefixed(&[]);
    let operations = operations();
    let root = fixture.stage(&store, &operations, &((0..=10000).into(), ()));
    {
        let mut state = fixture.store.state.lock().unwrap();
        state.publication_sequence = 23;
        state.batch_sequences = vec![23];
    }
    let client = Keyless::new(store, ((0..=10000).into(), ()));
    let first = client.clone();
    let proof = first
        .operation_range_proof(Location::new(14), Location::new(1), NZU32!(1), None)
        .await
        .unwrap();
    assert_eq!(proof.ops_root, root);
    assert!(proof.verify::<Sha256>());
    assert_eq!(
        proof.encoded_operations,
        vec![operations[1].encode().to_vec()]
    );
    fixture.store.state.lock().unwrap().calls.clear();
    let proof = client
        .operation_range_proof(Location::new(14), Location::new(1), NZU32!(1), None)
        .await
        .unwrap();
    assert_eq!(proof.ops_root, root);
    assert!(proof.verify::<Sha256>());
    assert_eq!(
        proof.encoded_operations,
        vec![operations[1].encode().to_vec()]
    );
    let calls = fixture.store.calls();
    let batch = boundary_batch(&calls, 14);
    assert_eq!(batch.keys, vec![Bytes::from(key(4, 1))]);
    assert_eq!(batch.min_sequence_number, Some(23));
    assert!(calls.iter().all(|call| !matches!(
        call,
        Call::Range(range) if range.mode == TraversalMode::Reverse
    )));

    fixture.store.state.lock().unwrap().rows.remove(&key(3, 14));
    let proof = client
        .operation_range_proof(Location::new(14), Location::new(1), NZU32!(1), None)
        .await
        .unwrap();
    assert_eq!(proof.ops_root, root);
    assert!(proof.verify::<Sha256>());
    assert_eq!(
        proof.encoded_operations,
        vec![operations[1].encode().to_vec()]
    );
    assert!(fixture.store.calls().iter().all(|call| !matches!(
        call,
        Call::Range(range) if range.mode == TraversalMode::Reverse
    )));
}

#[tokio::test]
async fn operations_multi_proof_reads_rows_and_nodes_in_one_batch() {
    let mut fixture = Fixture::new().await;
    let store = fixture.prefixed(&[]);
    let operations = operations();
    let root = fixture.stage(&store, &operations, &((0..=10000).into(), ()));
    let url = fixture.keyless(store).await;
    let client = proof_client(&url);
    let locations = [1u64, 7, 14];
    let verify = || async {
        let proof = client
            .operations(
                GetOperationsRequest {
                    tip: 14,
                    locations: locations.to_vec(),
                    ..Default::default()
                },
                &root,
            )
            .await
            .unwrap();
        assert_eq!(
            proof.operations,
            locations
                .map(|location| (
                    Location::new(location),
                    operations[location as usize].clone()
                ))
                .to_vec()
        );
    };

    // Cold: the watermark lookup, then rows, planned nodes, and the watermark row together.
    verify().await;
    let calls = fixture.store.calls();
    assert_eq!(calls.len(), 2);
    publication_range(&calls);
    let batch = boundary_batch(&calls, 14);
    for location in locations {
        assert!(batch.keys.contains(&Bytes::from(key(4, location))));
    }
    assert!(batch.keys.len() > locations.len());

    // Warm: cached publication, root context, and nodes leave only the operation rows.
    fixture.store.state.lock().unwrap().calls.clear();
    verify().await;
    let calls = fixture.store.calls();
    assert_eq!(calls.len(), 1);
    let batch = boundary_batch(&calls, 14);
    assert_eq!(
        batch.keys,
        locations
            .map(|location| Bytes::from(key(4, location)))
            .to_vec()
    );
}

async fn reject_invalid_native_multi_proof_requests<F: Graftable>() {
    // The empty Store records whether invalid requests reach it.
    let fixture = Fixture::new().await;
    let store = fixture.prefixed(&[]);
    let keyless = exoware_qmdb::adapter::Keyless::<F, Sha256, Vec<u8>>::new(
        store.clone(),
        ((0..=10000).into(), ()),
    );
    let ordered = exoware_qmdb::adapter::Ordered::<F, Sha256, Vec<u8>, Vec<u8>, 32>::new(
        store.clone(),
        ordered_cfg(),
        key_cfg(),
    );
    let immutable = exoware_qmdb::adapter::Immutable::<F, Sha256, Vec<u8>, Vec<u8>>::new(
        store.clone(),
        immutable_cfg(),
    );
    let unordered = exoware_qmdb::adapter::Unordered::<F, Sha256, Vec<u8>, Vec<u8>, 32>::new(
        store,
        ordered_cfg(),
    );
    let maximum = F::MAX_LEAVES.as_u64();

    // Malformed locations and tips outside the family's domain fail before Store access.
    for (tip, locations, overflow) in [
        (14, vec![], false),
        (14, vec![3, 3], false),
        (14, vec![7, 3], false),
        (14, vec![0, 15], false),
        (14, vec![maximum], false),
        (maximum, vec![0], true),
        (maximum.saturating_add(1), vec![0], true),
        (u64::MAX, vec![0], true),
    ] {
        let locations = locations.into_iter().map(Location::new).collect::<Vec<_>>();
        let errors = [
            keyless
                .operation_multi_proof(Location::new(tip), &locations, Some(99))
                .await
                .unwrap_err(),
            ordered
                .operation_multi_proof(Location::new(tip), &locations, Some(99))
                .await
                .unwrap_err(),
            immutable
                .operation_multi_proof(Location::new(tip), &locations, Some(99))
                .await
                .unwrap_err(),
            unordered
                .operation_multi_proof(Location::new(tip), &locations, Some(99))
                .await
                .unwrap_err(),
        ];
        for error in errors {
            assert!(matches!(
                (overflow, error),
                (true, exoware_qmdb::QmdbError::TipOverflow)
                    | (false, exoware_qmdb::QmdbError::InvalidRequestedLocations(_))
            ));
        }
        assert!(fixture.store.calls().is_empty());
    }

    // Valid requests reach watermark lookup, including those above the RPC count limit.
    for (tip, locations) in [
        (maximum - 1, vec![maximum - 1]),
        (1024, (0..=1024).collect()),
    ] {
        fixture.store.state.lock().unwrap().calls.clear();
        let locations = locations.into_iter().map(Location::new).collect::<Vec<_>>();
        let errors = [
            keyless
                .operation_multi_proof(Location::new(tip), &locations, None)
                .await
                .unwrap_err(),
            ordered
                .operation_multi_proof(Location::new(tip), &locations, None)
                .await
                .unwrap_err(),
            immutable
                .operation_multi_proof(Location::new(tip), &locations, None)
                .await
                .unwrap_err(),
            unordered
                .operation_multi_proof(Location::new(tip), &locations, None)
                .await
                .unwrap_err(),
        ];
        for error in errors {
            assert!(matches!(
                error,
                exoware_qmdb::QmdbError::NoPublishedWatermark { .. }
            ));
        }
        assert_eq!(fixture.store.calls().len(), 4);
    }
}

#[tokio::test]
async fn native_multi_proofs_reject_invalid_requests_before_store_access() {
    reject_invalid_native_multi_proof_requests::<mmr::Family>().await;
    reject_invalid_native_multi_proof_requests::<mmb::Family>().await;
}

#[tokio::test]
async fn native_multi_proofs_authenticate_large_requests_and_preserve_publication_floors() {
    for (unordered, count) in [false, true]
        .into_iter()
        .flat_map(|unordered| [15u64, 2051].map(|count| (unordered, count)))
    {
        // Stage a complete operation log ending in a commit at the proof tip.
        let tip = count - 1;
        let fixture = Fixture::new().await;
        let store = fixture.prefixed(&[]);
        let (root, encoded) = if unordered {
            let operations = (0..count)
                .map(|index| {
                    if index == tip {
                        UnorderedOp::Commit(None, Location::new(4))
                    } else {
                        UnorderedOp::Delete(index.to_be_bytes().to_vec())
                    }
                })
                .collect::<Vec<_>>();
            (
                fixture.stage(&store, &operations, &ordered_cfg()),
                operations.iter().map(|op| op.encode()).collect::<Vec<_>>(),
            )
        } else {
            let operations = (0..count)
                .map(|index| {
                    if index == tip {
                        Operation::Commit(None, Location::new(0))
                    } else {
                        Operation::Append(index.to_be_bytes().to_vec())
                    }
                })
                .collect::<Vec<_>>();
            (
                fixture.stage(&store, &operations, &((0..=10000).into(), ())),
                operations.iter().map(|op| op.encode()).collect::<Vec<_>>(),
            )
        };

        // Publication is visible above the requested floor, and proof reads see later sequences.
        {
            let mut state = fixture.store.state.lock().unwrap();
            state.publication_sequence = 23;
            state.batch_sequences = vec![31, 47];
        }

        // The larger request proves 1026 noncontiguous locations, including the tip.
        let locations = if count == 15 {
            vec![Location::new(0), Location::new(7), Location::new(tip)]
        } else {
            (0..count).step_by(2).map(Location::new).collect()
        };
        assert_eq!(locations.len(), if count == 15 { 3 } else { 1026 });
        let mut proof = if unordered {
            Unordered::new(store, ordered_cfg())
                .operation_multi_proof(Location::new(tip), &locations, Some(17))
                .await
                .unwrap()
        } else {
            Keyless::new(store, ((0..=10000).into(), ()))
                .operation_multi_proof(Location::new(tip), &locations, Some(17))
                .await
                .unwrap()
        };

        // Authenticate every requested operation against the independently staged root.
        assert_eq!(proof.tip, Location::new(tip));
        assert_eq!(proof.ops_root, root);
        assert!(proof.verify::<Sha256>());
        assert_eq!(
            proof.encoded_operations,
            locations
                .iter()
                .map(|&location| (location, encoded[location.as_u64() as usize].clone()))
                .collect::<Vec<_>>()
        );

        // Proof reads require at least the sequence that made publication visible.
        let calls = fixture.store.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(publication_range(&calls).min_sequence_number, Some(17));
        assert_eq!(boundary_batch(&calls, tip).min_sequence_number, Some(23));

        // Tampering with an operation must fail verification.
        let mut tampered = proof.encoded_operations[1].1.to_vec();
        tampered[0] ^= 1;
        proof.encoded_operations[1].1 = tampered.into();
        assert!(!proof.verify::<Sha256>());
    }
}

/// Root and unproved value reads on a cold reader send the caller's floor to the watermark
/// lookup, so a floor above the publication sequence aborts there.
#[tokio::test]
async fn cold_root_and_value_reads_send_floor_to_watermark_lookup() {
    // Stage each database kind in its own Store. Each Store serves the publication and every
    // later read at sequence 23.
    let unordered_operations = (0..15)
        .map(|index| {
            if index == 14 {
                UnorderedOp::Commit(None, Location::new(4))
            } else {
                UnorderedOp::Delete(vec![index])
            }
        })
        .collect::<Vec<_>>();
    let fixtures = [
        Fixture::new().await,
        Fixture::new().await,
        Fixture::new().await,
        Fixture::new().await,
    ];
    let [keyless, immutable, ordered, unordered] = &fixtures;
    keyless.stage(
        &keyless.prefixed(&[]),
        &operations(),
        &((0..=10000).into(), ()),
    );
    immutable.stage(
        &immutable.prefixed(&[]),
        &immutable_operations(),
        &immutable_cfg(),
    );
    ordered.stage(
        &ordered.prefixed(&[]),
        &ordered_operations(),
        &ordered_cfg(),
    );
    unordered.stage(
        &unordered.prefixed(&[]),
        &unordered_operations,
        &ordered_cfg(),
    );
    for fixture in &fixtures {
        let mut state = fixture.store.state.lock().unwrap();
        state.publication_sequence = 23;
        state.get_sequence = 23;
        state.batch_sequences = vec![23];
    }

    // Each read builds a fresh reader, so its first Store call is the watermark lookup.
    let cold_keyless = || Keyless::new(keyless.prefixed(&[]), ((0..=10000).into(), ()));
    let cold_immutable = || Immutable::new(immutable.prefixed(&[]), immutable_cfg());
    let cold_ordered = || Ordered::new(ordered.prefixed(&[]), ordered_cfg(), key_cfg());
    let cold_unordered = || Unordered::new(unordered.prefixed(&[]), ordered_cfg());
    let tip = Location::new(14);
    let keys = [vec![1]];
    for (floor, published) in [(Some(17), true), (Some(24), false)] {
        let reads = [
            (
                "keyless root_at",
                keyless,
                async { cold_keyless().root_at(tip, floor).await.map(drop) }.boxed_local(),
            ),
            (
                "keyless get_at",
                keyless,
                async {
                    cold_keyless()
                        .get_at(tip, Location::new(1), floor)
                        .await
                        .map(drop)
                }
                .boxed_local(),
            ),
            (
                "immutable root_at",
                immutable,
                async { cold_immutable().root_at(tip, floor).await.map(drop) }.boxed_local(),
            ),
            (
                "immutable get_at",
                immutable,
                async {
                    cold_immutable()
                        .get_at(tip, &keys[0], floor)
                        .await
                        .map(drop)
                }
                .boxed_local(),
            ),
            (
                "ordered root_at",
                ordered,
                async { cold_ordered().root_at(tip, floor).await.map(drop) }.boxed_local(),
            ),
            (
                "ordered ops_root_at",
                ordered,
                async { cold_ordered().ops_root_at(tip, floor).await.map(drop) }.boxed_local(),
            ),
            (
                "ordered get_many_at",
                ordered,
                async {
                    cold_ordered()
                        .get_many_at(tip, &keys, floor)
                        .await
                        .map(drop)
                }
                .boxed_local(),
            ),
            (
                "unordered root_at",
                unordered,
                async { cold_unordered().root_at(tip, floor).await.map(drop) }.boxed_local(),
            ),
            (
                "unordered ops_root_at",
                unordered,
                async { cold_unordered().ops_root_at(tip, floor).await.map(drop) }.boxed_local(),
            ),
            (
                "unordered get_many_at",
                unordered,
                async {
                    cold_unordered()
                        .get_many_at(tip, &keys, floor)
                        .await
                        .map(drop)
                }
                .boxed_local(),
            ),
        ];

        // The floor reaches the watermark lookup, and a floor the publication does not meet ends
        // the read there.
        for (name, fixture, read) in reads {
            fixture.store.state.lock().unwrap().calls.clear();
            let result = read.await;
            let calls = fixture.store.calls();
            assert!(
                matches!(
                    calls.first(),
                    Some(Call::Range(range)) if range.mode == TraversalMode::Reverse
                        && range.min_sequence_number == floor
                ),
                "{name} must send its floor to the watermark lookup"
            );
            if published {
                result.unwrap_or_else(|error| panic!("{name} must succeed: {error}"));
                // Only the multi-key reads batch their update lookups, and those require the
                // sequence that made the publication visible.
                let floors = calls
                    .iter()
                    .filter_map(|call| match call {
                        Call::RangeMany(range_many) => Some(range_many.min_sequence_number),
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                assert_eq!(!floors.is_empty(), name.ends_with("get_many_at"), "{name}");
                assert!(floors.iter().all(|floor| *floor == Some(23)), "{name}");
            } else {
                assert!(
                    matches!(
                        result,
                        Err(exoware_qmdb::QmdbError::Client(ref error))
                            if error.rpc_code() == Some(ErrorCode::Aborted)
                    ),
                    "{name} must abort in the watermark lookup"
                );
                assert_eq!(calls.len(), 1, "{name} must stop at the watermark lookup");
            }
        }
    }
}

#[tokio::test]
async fn native_fixed_keyless_large_multi_proof_matches_browser_fixture() {
    use commonware_storage::qmdb::{keyless::fixed, value::FixedEncoding};
    use commonware_utils::sequence::FixedBytes;
    use exoware_qmdb::proof::encode_operation_multi_proof;

    type Value = FixedBytes<16>;
    type FixedOperation = fixed::Operation<mmr::Family, Value>;
    let fixture = Fixture::new().await;
    let store = fixture.prefixed(&[]);
    let tip = 1025;
    let mut operations = (0..tip)
        .map(|index: u64| FixedOperation::Append(Value::new(u128::from(index).to_be_bytes())))
        .collect::<Vec<_>>();
    operations.push(FixedOperation::Commit(None, Location::new(0)));
    let root = fixture.stage(&store, &operations, &());
    let locations = (0..tip).map(Location::new).collect::<Vec<_>>();
    let proof =
        exoware_qmdb::adapter::Keyless::<mmr::Family, Sha256, Value, FixedEncoding<Value>>::new(
            store,
            (),
        )
        .operation_multi_proof(Location::new(tip), &locations, None)
        .await
        .unwrap();
    assert_eq!(proof.encoded_operations.len(), 1025);
    assert_eq!(proof.ops_root, root);
    assert!(proof.verify::<Sha256>());
    assert_eq!(
        proof.encoded_operations,
        locations
            .iter()
            .map(|&location| (location, operations[location.as_u64() as usize].encode()))
            .collect::<Vec<_>>()
    );

    let contents = format!(
        "{}\n{tip} {}\n{}\n{}\n",
        hex::encode(root),
        locations
            .iter()
            .map(|location| location.as_u64().to_string())
            .collect::<Vec<_>>()
            .join(","),
        hex::encode(encode_operation_multi_proof(&proof)),
        proof
            .encoded_operations
            .iter()
            .map(|(_, operation)| hex::encode(operation))
            .collect::<Vec<_>>()
            .join("\n"),
    );
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../ts/test/fixtures/operations/keyless_large_mmr.txt");
    if std::env::var_os("UPDATE_FIXTURES").is_some() {
        std::fs::write(&path, &contents).unwrap();
    }
    assert_eq!(std::fs::read_to_string(path).unwrap(), contents);
}

#[tokio::test]
async fn eleven_concurrent_singletons_fetch_each_node_once() {
    let mut fixture = Fixture::new().await;
    let store = fixture.prefixed(&[]);
    let operations = operations();
    let root = fixture.stage(&store, &operations, &((0..=10000).into(), ()));
    let gate = Gate::new();
    fixture.store.state.lock().unwrap().batch_gate = Some(gate.clone());
    let url = fixture.keyless(store).await;
    let client = proof_client(&url);
    let mut queries = Vec::new();
    let first = client.clone();
    queries.push(tokio::spawn(async move {
        first.operation_range(request(14, 0, 1), &root).await
    }));
    gate.wait().await;
    for location in 1..11 {
        let client = client.clone();
        queries.push(tokio::spawn(async move {
            client
                .operation_range(request(14, location, 1), &root)
                .await
        }));
    }
    fixture
        .store
        .wait_for_calls(
            1,
            |call| matches!(call, Call::Range(range) if range.mode == TraversalMode::Reverse),
        )
        .await;
    fixture
        .store
        .wait_for_calls(11, |call| matches!(call, Call::GetMany(_)))
        .await;
    assert!(queries.iter().all(|query| !query.is_finished()));
    gate.open();
    for (location, query) in queries.into_iter().enumerate() {
        let proof = tokio::time::timeout(Duration::from_secs(5), query)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(proof.operations, operations[location..location + 1]);
    }
    let calls = fixture.store.calls();
    assert_eq!(
        calls.len(),
        12,
        "publication is shared across proof batches"
    );
    let mut nodes = BTreeMap::new();
    for call in &calls {
        if let Call::GetMany(batch) = call {
            assert_eq!(
                batch.keys.len(),
                batch.keys.iter().collect::<BTreeSet<_>>().len()
            );
            for key in &batch.keys {
                if key[0] == NODE_FAMILY {
                    *nodes.entry(key.clone()).or_insert(0) += 1;
                }
            }
        }
    }
    assert!(!nodes.is_empty());
    assert!(
        nodes.values().all(|&count| count == 1),
        "node fetch counts {nodes:?}"
    );
    assert_eq!(
        calls
            .iter()
            .filter(|call| {
                matches!(call, Call::Range(range) if range.mode == TraversalMode::Reverse)
            })
            .count(),
        1
    );
    assert!(calls.iter().all(|call| !matches!(
        call,
        Call::Range(range) if range.mode == TraversalMode::Forward
    )));
}

#[tokio::test]
async fn cancelled_node_leader_does_not_make_follower_wait_for_replacement() {
    let fixture = Fixture::new().await;
    let store = fixture.prefixed(&[]);
    let operations = operations();
    let root = fixture.stage(&store, &operations, &((0..=10000).into(), ()));
    let client = Keyless::new(store, ((0..=10000).into(), ()));
    let read = |client: Keyless| async move {
        client
            .operation_range_proof(Location::new(14), Location::new(1), NZU32!(1), None)
            .await
    };
    let leader_gate = Gate::new();
    {
        let mut state = fixture.store.state.lock().unwrap();
        state.publication_sequence = 23;
        state.batch_sequences = vec![47];
        state.batch_gate = Some(leader_gate.clone());
    }
    let leader = tokio::spawn(read(client.clone()));
    leader_gate.wait().await;

    // Hold the follower's metadata read so a replacement can claim the cancelled flight.
    let follower_gate = Gate::new();
    fixture.store.state.lock().unwrap().batch_gate = Some(follower_gate.clone());
    let mut follower = tokio::spawn(read(client.clone()));
    follower_gate.wait().await;
    leader.abort();
    assert!(leader.await.unwrap_err().is_cancelled());

    let replacement_gate = Gate::new();
    fixture.store.state.lock().unwrap().batch_gate = Some(replacement_gate.clone());
    let replacement = tokio::spawn(read(client));
    replacement_gate.wait().await;
    follower_gate.open();
    let result = tokio::time::timeout(Duration::from_secs(1), &mut follower).await;
    assert!(!replacement.is_finished());
    replacement_gate.open();
    leader_gate.open();
    let _ = replacement.await.unwrap().unwrap();
    if result.is_err() {
        let _ = follower.await.unwrap().unwrap();
    }
    let proof = result
        .expect("follower must read unresolved nodes without joining the replacement flight")
        .unwrap()
        .unwrap();
    assert_eq!(proof.ops_root, root);
    assert!(proof.verify::<Sha256>());
    assert_eq!(
        proof.encoded_operations,
        vec![operations[1].encode().to_vec()]
    );

    let calls = fixture.store.calls();
    let batches = calls
        .iter()
        .filter_map(|call| match call {
            Call::GetMany(batch) => Some(batch),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(batches.len(), 4);
    assert!(batches[1].keys.iter().all(|key| key[0] != NODE_FAMILY));
    assert!(batches[3].keys.iter().all(|key| key[0] == NODE_FAMILY));
    assert_eq!(batches[3].min_sequence_number, Some(23));
}

#[tokio::test]
async fn ordered_and_immutable_overlap_wire_reads_and_verify_typed_proofs() {
    for variant in [HistoricalVariant::Ordered, HistoricalVariant::Immutable] {
        let mut fixture = Fixture::new().await;
        let store = fixture.prefixed(&[]);
        let root = stage_variant(&fixture, &store, variant);
        let batch_gate = Gate::new();
        let range_gate = Gate::new();
        {
            let mut state = fixture.store.state.lock().unwrap();
            state.publication_sequence = 23;
            state.batch_sequences = vec![31, 47];
            state.range_sequence = 41;
            state.batch_gate = Some(batch_gate.clone());
            state.range_gate = Some(range_gate.clone());
        }
        let url = serve_variant(&mut fixture, store, variant).await;
        let mut query = request(14, 2, 9);
        query.min_sequence_number = Some(17);
        let task =
            tokio::spawn(async move { verify_variant_range(variant, &url, query, &root).await });
        batch_gate.wait().await;
        range_gate.wait().await;
        assert!(!task.is_finished());
        batch_gate.open();
        range_gate.open();
        task.await.unwrap();

        let calls = fixture.store.calls();
        assert_eq!(calls.len(), 3, "unexpected calls for {variant:?}");
        let publication = publication_range(&calls);
        assert_eq!(publication.min_sequence_number, Some(17));
        let batch = calls
            .iter()
            .find_map(|call| match call {
                Call::GetMany(batch) => Some(batch),
                _ => None,
            })
            .unwrap();
        let range = operation_range(&calls);
        assert_eq!(batch.min_sequence_number, Some(23));
        assert_eq!(range.min_sequence_number, Some(23));
        assert_eq!(range.start.as_ref(), key(4, 2));
        assert_eq!(range.end.as_ref(), key(4, 10));
        assert_eq!(
            batch.keys.contains(&Bytes::from(key(9, 14))),
            matches!(variant, HistoricalVariant::Ordered)
        );
        assert!(batch.keys.iter().any(|key| key[0] == NODE_FAMILY));
        assert_eq!(
            batch.keys.len(),
            batch.keys.iter().collect::<BTreeSet<_>>().len()
        );
    }
}

#[tokio::test]
async fn ordered_and_immutable_clones_reuse_publication_and_proof_caches() {
    for variant in [HistoricalVariant::Ordered, HistoricalVariant::Immutable] {
        let fixture = Fixture::new().await;
        let store = fixture.prefixed(&[]);
        let root = stage_variant(&fixture, &store, variant);
        {
            let mut state = fixture.store.state.lock().unwrap();
            state.publication_sequence = 23;
            state.batch_sequences = vec![31];
        }
        match variant {
            HistoricalVariant::Ordered => {
                let client = Ordered::new(store, ordered_cfg(), key_cfg());
                let first = client.clone();
                let proof = first
                    .operation_range_proof(Location::new(14), Location::new(1), NZU32!(1), None)
                    .await
                    .unwrap();
                assert_eq!(proof.ops_root, root);
                assert!(proof.verify::<Sha256>());
                assert_eq!(
                    proof.encoded_operations,
                    vec![ordered_operations()[1].encode().to_vec()]
                );
                fixture.store.state.lock().unwrap().calls.clear();
                let proof = client
                    .operation_range_proof(Location::new(14), Location::new(1), NZU32!(1), None)
                    .await
                    .unwrap();
                assert_eq!(proof.ops_root, root);
                assert!(proof.verify::<Sha256>());
                assert_eq!(
                    proof.encoded_operations,
                    vec![ordered_operations()[1].encode().to_vec()]
                );
                fixture.store.state.lock().unwrap().rows.remove(&key(3, 14));
                let proof = client
                    .operation_range_proof(Location::new(14), Location::new(1), NZU32!(1), None)
                    .await
                    .unwrap();
                assert_eq!(proof.ops_root, root);
                assert!(proof.verify::<Sha256>());
                assert_eq!(
                    proof.encoded_operations,
                    vec![ordered_operations()[1].encode().to_vec()]
                );
            }
            HistoricalVariant::Immutable => {
                let client = Immutable::new(store, immutable_cfg());
                let first = client.clone();
                let proof = first
                    .operation_range_proof(Location::new(14), Location::new(1), NZU32!(1), None)
                    .await
                    .unwrap();
                assert_eq!(proof.ops_root, root);
                assert!(proof.verify::<Sha256>());
                assert_eq!(
                    proof.encoded_operations,
                    vec![immutable_operations()[1].encode().to_vec()]
                );
                fixture.store.state.lock().unwrap().calls.clear();
                let proof = client
                    .operation_range_proof(Location::new(14), Location::new(1), NZU32!(1), None)
                    .await
                    .unwrap();
                assert_eq!(proof.ops_root, root);
                assert!(proof.verify::<Sha256>());
                assert_eq!(
                    proof.encoded_operations,
                    vec![immutable_operations()[1].encode().to_vec()]
                );
                fixture.store.state.lock().unwrap().rows.remove(&key(3, 14));
                let proof = client
                    .operation_range_proof(Location::new(14), Location::new(1), NZU32!(1), None)
                    .await
                    .unwrap();
                assert_eq!(proof.ops_root, root);
                assert!(proof.verify::<Sha256>());
                assert_eq!(
                    proof.encoded_operations,
                    vec![immutable_operations()[1].encode().to_vec()]
                );
            }
        }
        let calls = fixture.store.calls();
        assert!(calls.iter().all(|call| !matches!(
            call,
            Call::Range(range) if range.mode == TraversalMode::Reverse
        )));
        let batches = calls
            .iter()
            .filter_map(|call| match call {
                Call::GetMany(batch) => Some(batch),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(batches.len(), 2);
        let batch = batches[0];
        assert!(batch.keys.contains(&Bytes::from(key(4, 1))));
        assert_eq!(
            batch.keys.contains(&Bytes::from(key(9, 14))),
            matches!(variant, HistoricalVariant::Ordered)
        );
        assert!(batch.keys.iter().all(|key| key[0] != NODE_FAMILY));
        assert_eq!(batch.min_sequence_number, Some(23));
    }
}

#[tokio::test]
async fn ordered_and_immutable_concurrent_singletons_share_in_flight_nodes() {
    for variant in [HistoricalVariant::Ordered, HistoricalVariant::Immutable] {
        let mut fixture = Fixture::new().await;
        let store = fixture.prefixed(&[]);
        let root = stage_variant(&fixture, &store, variant);
        let gate = Gate::new();
        fixture.store.state.lock().unwrap().batch_gate = Some(gate.clone());
        let url = serve_variant(&mut fixture, store, variant).await;
        let mut tasks = Vec::new();
        let first_url = url.clone();
        tasks.push(tokio::spawn(async move {
            verify_variant_range(variant, &first_url, request(14, 0, 1), &root).await
        }));
        gate.wait().await;
        for location in 1..4 {
            let url = url.clone();
            tasks.push(tokio::spawn(async move {
                verify_variant_range(variant, &url, request(14, location, 1), &root).await
            }));
        }
        fixture
            .store
            .wait_for_calls(4, |call| matches!(call, Call::GetMany(_)))
            .await;
        assert!(tasks.iter().all(|task| !task.is_finished()));
        gate.open();
        for task in tasks {
            task.await.unwrap();
        }

        let calls = fixture.store.calls();
        assert_eq!(calls.len(), 5, "unexpected calls for {variant:?}");
        let mut node_fetches = BTreeMap::new();
        for call in &calls {
            if let Call::GetMany(batch) = call {
                for key in &batch.keys {
                    if key[0] == NODE_FAMILY {
                        *node_fetches.entry(key.clone()).or_insert(0) += 1;
                    }
                }
            }
        }
        assert!(!node_fetches.is_empty());
        assert!(node_fetches.values().all(|count| *count == 1));
        assert_eq!(
            calls
                .iter()
                .filter(|call| {
                    matches!(call, Call::Range(range) if range.mode == TraversalMode::Reverse)
                })
                .count(),
            1
        );
        assert!(calls.iter().all(|call| !matches!(
            call,
            Call::Range(range) if range.mode == TraversalMode::Forward
        )));
    }
}

#[tokio::test]
async fn separate_namespaces_do_not_share_cached_nodes_or_roots() {
    let mut fixture = Fixture::new().await;
    let mut roots = Vec::new();
    let mut urls = Vec::new();
    for prefix in [0xa1, 0xb2] {
        let store = fixture.prefixed(&[prefix]);
        let operations = vec![
            Operation::Append(vec![prefix]),
            Operation::Commit(None, Location::new(0)),
        ];
        roots.push(fixture.stage(&store, &operations, &((0..=10000).into(), ())));
        urls.push(fixture.keyless(store).await);
    }
    assert_ne!(roots[0], roots[1]);
    for (index, prefix) in [0xa1, 0xb2].into_iter().enumerate() {
        let proof = proof_client(&urls[index])
            .operation_range(request(1, 0, 1), &roots[index])
            .await
            .unwrap();
        assert_eq!(proof.operations, vec![Operation::Append(vec![prefix])]);
    }
    let calls = fixture.store.calls();
    assert_eq!(calls.len(), 4);
    for (pair, prefix) in calls.as_chunks::<2>().0.iter().zip([0xa1, 0xb2]) {
        assert!(matches!(&pair[0], Call::Range(range)
            if range.mode == TraversalMode::Reverse && range.start[0] == prefix));
        let Call::GetMany(batch) = &pair[1] else {
            panic!("namespace must fetch its proof rows")
        };
        assert!(batch.keys.iter().all(|key| key[0] == prefix));
        assert!(batch.keys.iter().any(|key| key[1] == NODE_FAMILY));
    }
}

fn prefix_root(operations: &[UnorderedOp], floor: u64) -> Digest {
    let hasher = commonware_storage::qmdb::hasher::<Sha256>();
    let base = Mem::<mmr::Family, Digest>::new();
    let digests = operations.iter().enumerate().map(|(index, operation)| {
        hasher.leaf_digest(
            Position::try_from(Location::<mmr::Family>::new(index as u64)).unwrap(),
            &operation.encode(),
        )
    });
    let inactive =
        mmr::Family::inactive_peaks(Location::new(operations.len() as u64), Location::new(floor));
    assert!(
        inactive > 0,
        "the fixture must authenticate a nonzero inactive prefix"
    );
    base.new_batch()
        .add_leaf_digests(digests)
        .merkleize(&base, &hasher)
        .root(&hasher, inactive)
        .unwrap()
}

#[tokio::test]
async fn unordered_noncommit_tip_shares_floor_without_waiting_for_operation_scan() {
    let fixture = Fixture::new().await;
    let store = fixture.prefixed(&[]);
    let operations = vec![
        UnorderedOp::Commit(None, Location::new(0)),
        UnorderedOp::Delete(b"first".to_vec()),
        UnorderedOp::Delete(b"second".to_vec()),
        UnorderedOp::Delete(b"third".to_vec()),
        UnorderedOp::Commit(None, Location::new(4)),
        UnorderedOp::Delete(b"fourth".to_vec()),
        UnorderedOp::Delete(b"fifth".to_vec()),
        UnorderedOp::Commit(None, Location::new(4)),
    ];
    let cfg = (((0..=10000).into(), ()), ((0..=10000).into(), ()));
    fixture.stage(&store, &operations, &cfg);
    let root = prefix_root(&operations[..7], 4);
    let range_gate = Gate::new();
    fixture.store.state.lock().unwrap().range_gate = Some(range_gate.clone());
    let client = Unordered::new(store, cfg);
    let range_client = client.clone();
    let range = tokio::spawn(async move {
        range_client
            .operation_range_proof(Location::new(6), Location::new(0), NZU32!(2), None)
            .await
    });
    range_gate.wait().await;
    let mut singleton = tokio::spawn(async move {
        client
            .operation_range_proof(Location::new(6), Location::new(6), NZU32!(1), None)
            .await
    });
    let result = tokio::time::timeout(Duration::from_secs(1), &mut singleton).await;
    assert!(!range.is_finished());
    range_gate.open();
    let range_proof = range.await.unwrap().unwrap();
    assert_eq!(range_proof.ops_root, root);
    assert!(range_proof.verify::<Sha256>());
    assert_eq!(
        range_proof.encoded_operations,
        operations[..2]
            .iter()
            .map(|operation| operation.encode().to_vec())
            .collect::<Vec<_>>()
    );
    if result.is_err() {
        let _ = singleton.await.unwrap().unwrap();
    }
    let proof = result
        .expect("shared floor initialization must not wait for the operation scan")
        .unwrap()
        .unwrap();
    assert_eq!(proof.ops_root, root);
    assert!(proof.verify::<Sha256>());
    assert_eq!(
        proof.encoded_operations,
        vec![operations[6].encode().to_vec()]
    );
    let calls = fixture.store.calls();
    for location in [4, 5] {
        assert_eq!(
            calls
                .iter()
                .filter(|call| {
                    matches!(call, Call::Get(get) if get.key.as_ref() == key(4, location))
                })
                .count(),
            1,
            "the backward floor walk must be shared"
        );
    }
}

#[tokio::test]
async fn missing_witness_is_reloaded_after_a_successful_cached_proof() {
    let mut fixture = Fixture::new().await;
    let store = fixture.prefixed(&[]);
    let operations = vec![UnorderedOp::Commit(None, Location::new(0))];
    let cfg = (((0..=10000).into(), ()), ((0..=10000).into(), ()));
    let root = fixture.stage(&store, &operations, &cfg);
    let url = fixture.unordered(store, cfg).await;
    let client = OperationLogClient::<_, mmr::Family, Sha256, UnorderedOp>::plaintext(&url, cfg);
    let _ = client
        .operation_range(request(0, 0, 1), &root)
        .await
        .unwrap();

    // A missing witness may be published later and must remain visible to this client.
    fixture
        .store
        .state
        .lock()
        .unwrap()
        .rows
        .insert(key(9, 0), Bytes::from_static(b"corrupt"));
    fixture.store.state.lock().unwrap().calls.clear();
    let error = common::operation_log_rpc_client(&url)
        .get_operation_range(request(0, 0, 1))
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Internal);
    assert!(error.message.unwrap().contains("witness"));
    let calls = fixture.store.calls();
    assert!(boundary_batch(&calls, 0)
        .keys
        .contains(&Bytes::from(key(9, 0))));
}

#[tokio::test]
async fn store_floor_rejections_survive_publication_and_late_batch_frames() {
    for (floor, publication, batches, expected_calls) in [
        (7, 0, vec![0], 1),
        (0, 23, vec![0], 2),
        (0, 23, vec![23, 19], 2),
    ] {
        let mut fixture = Fixture::new().await;
        let store = fixture.prefixed(&[]);
        fixture.stage(&store, &operations(), &((0..=10000).into(), ()));
        {
            let mut state = fixture.store.state.lock().unwrap();
            state.publication_sequence = publication;
            state.batch_sequences = batches;
        }
        let url = fixture.keyless(store).await;
        let mut query = request(14, 1, 1);
        query.min_sequence_number = Some(floor);
        let error = common::operation_log_rpc_client(&url)
            .get_operation_range(query)
            .await
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::Aborted);
        let calls = fixture.store.calls();
        assert_eq!(calls.len(), expected_calls);
        if expected_calls == 2 {
            assert_eq!(boundary_batch(&calls, 14).min_sequence_number, Some(23));
        }
    }
}

#[tokio::test]
async fn late_batch_errors_preserve_all_structured_details() {
    for code in [
        ErrorCode::Aborted,
        ErrorCode::Unavailable,
        ErrorCode::DeadlineExceeded,
    ] {
        let mut fixture = Fixture::new().await;
        let store = fixture.prefixed(&[]);
        fixture.stage(&store, &operations(), &((0..=10000).into(), ()));
        let info = ErrorInfo {
            reason: "REPLICA_BEHIND".into(),
            domain: "operation-range-test".into(),
            ..Default::default()
        };
        let mut retry = RetryInfo::default();
        retry.retry_delay.get_or_insert_default().seconds = 3;
        let expected = with_query_detail(
            with_retry_info_detail(
                with_error_info_detail(ConnectError::new(code, "proof batch failed"), info.clone()),
                retry.clone(),
            ),
            detail(19),
        );
        {
            let mut state = fixture.store.state.lock().unwrap();
            state.publication_sequence = 23;
            state.batch_sequences = vec![23];
            state.batch_error = Some(expected);
        }
        let url = fixture.keyless(store).await;
        let error = common::operation_log_rpc_client(&url)
            .get_operation_range(request(14, 1, 1))
            .await
            .unwrap_err();
        let decoded = decode_connect_error(&error).unwrap();
        assert_eq!(decoded.code, code);
        assert_eq!(decoded.message.as_deref(), Some("proof batch failed"));
        assert_eq!(decoded.error_info, Some(info));
        assert_eq!(decoded.retry_info, Some(retry));
        assert_eq!(decoded.query_detail, Some(detail(19)));
        assert_eq!(
            boundary_batch(&fixture.store.calls(), 14).min_sequence_number,
            Some(23)
        );
    }
}
