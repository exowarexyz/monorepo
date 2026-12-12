//! Local E2E: ephemeral RocksDB dir + simulator on an ephemeral port (no env vars).

#![allow(refining_impl_trait)]

use axum::{
    routing::get,
    serve::{Listener, ListenerExt},
    Router,
};
use commonware_codec::{Decode as _, Encode as _, Read};
use commonware_cryptography::Digest;
use commonware_parallel::Sequential;
use commonware_runtime::buffer::paged::CacheRef;
use commonware_storage::{
    journal::{
        authenticated::{Config as MerkleConfig, ResidentHeight},
        contiguous::variable::Config as VariableJournalConfig,
    },
    merkle::{Family, Graftable},
    qmdb::{
        any::{
            self,
            operation::{Operation as AnyOperation, Update},
        },
        current, immutable, keyless,
    },
    translator::TwoCap,
};
use commonware_utils::NZUsize;
use connectrpc::{
    client::ClientConfig, ConnectError, ConnectRpcService, ErrorCode, RequestContext as Context,
    ServiceRequest,
};
use exoware_qmdb::{
    adapter::upload::{
        prepare_publication, stage_authenticated_range, stage_watermark, Publication,
        PublicationCfg, UploadOperation,
    },
    service::proto::qmdb::v1::{
        GetOperationRangeRequest, GetOperationRangeResponse, GetOperationsRequest,
        GetOperationsResponse, OperationLogService, OperationLogServiceClient,
        OperationLogServiceServer, SubscribeRequest, SubscribeResponse,
    },
    QmdbError,
};
use exoware_sdk::{proto::PreferZstdHttpClient, transport::set_tcp_nodelay, StoreClient};
use std::{convert::Infallible, num::NonZeroU64, time::Duration};

#[allow(dead_code)]
pub fn merkle_config(prefix: &str) -> MerkleConfig<Sequential> {
    MerkleConfig {
        partition: format!("{prefix}-merkle-metadata"),
        resident_height: ResidentHeight::default(),
        replay_buffer: NZUsize!(1024),
        strategy: Sequential,
    }
}

#[allow(dead_code)]
pub fn variable_journal_config<C>(
    prefix: &str,
    page_cache: CacheRef,
    codec_config: C,
    items_per_section: NonZeroU64,
) -> VariableJournalConfig<C> {
    VariableJournalConfig {
        partition: format!("{prefix}-log"),
        items_per_section,
        compression: None,
        codec_config,
        page_cache,
        write_buffer: NZUsize!(1024),
        replay_buffer: NZUsize!(1024),
    }
}

#[allow(dead_code)]
pub fn keyless_variable_config<C>(
    prefix: &str,
    page_cache: CacheRef,
    codec_config: C,
    items_per_section: NonZeroU64,
) -> keyless::variable::Config<C, Sequential> {
    keyless::Config {
        merkle: merkle_config(prefix),
        log: variable_journal_config(prefix, page_cache, codec_config, items_per_section),
        init_concurrency: NZUsize!(1),
    }
}

#[allow(dead_code)]
pub fn any_variable_config<C>(
    prefix: &str,
    page_cache: CacheRef,
    codec_config: C,
    items_per_section: NonZeroU64,
) -> any::Config<TwoCap, VariableJournalConfig<C>, Sequential> {
    any::Config {
        merkle: merkle_config(prefix),
        log: variable_journal_config(prefix, page_cache, codec_config, items_per_section),
        translator: TwoCap,
        init_cache: None,
        init_buffer: NZUsize!(1 << 21),
        init_concurrency: NZUsize!(1),
    }
}

#[allow(dead_code)]
pub fn current_variable_config<C>(
    prefix: &str,
    page_cache: CacheRef,
    codec_config: C,
    items_per_section: NonZeroU64,
) -> current::Config<TwoCap, VariableJournalConfig<C>, Sequential> {
    current::Config {
        merkle: merkle_config(prefix),
        log: variable_journal_config(prefix, page_cache, codec_config, items_per_section),
        grafted_metadata_partition: format!("{prefix}-grafted-metadata"),
        translator: TwoCap,
        init_cache: None,
        init_buffer: NZUsize!(1 << 21),
        init_concurrency: NZUsize!(1),
    }
}

#[allow(dead_code)]
pub fn immutable_variable_config<C>(
    prefix: &str,
    page_cache: CacheRef,
    codec_config: C,
    items_per_section: NonZeroU64,
) -> immutable::variable::Config<TwoCap, C, Sequential> {
    immutable::Config {
        merkle: merkle_config(prefix),
        log: variable_journal_config(prefix, page_cache, codec_config, items_per_section),
        translator: TwoCap,
        init_buffer: NZUsize!(1 << 21),
        init_concurrency: NZUsize!(1),
    }
}

/// Spawns a local simulator and returns a client for it.
#[allow(dead_code)]
pub async fn local_store_client() -> StoreClient {
    let (_task, url) = exoware_simulator::open_temp()
        .await
        .expect("spawn simulator");
    StoreClient::new(&url)
}

#[allow(dead_code)]
pub async fn retry<F, Fut, T>(f: F, label: &str) -> T
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = Result<T, QmdbError>>,
{
    for attempt in 1..=15 {
        match f().await {
            Ok(v) => return v,
            Err(e) if attempt < 15 => {
                eprintln!("{label}: attempt {attempt}/{e}, retrying...");
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            Err(e) => panic!("{label}: failed after 15 attempts: {e}"),
        }
    }
    panic!("{label}: exhausted retries");
}

mod operations;
pub use operations::prepare_operations;

#[allow(dead_code)]
pub async fn commit_operations<F, Op>(
    client: &exoware_sdk::PrefixedStoreClient,
    operations: &[Op],
    cfg: &Op::Cfg,
) -> Result<(), QmdbError>
where
    F: Family,
    Op: UploadOperation<F>,
{
    let (_, prepared) = prepare_operations::<F, Op>(operations, cfg);
    let mut batch = exoware_sdk::StoreWriteBatch::new();
    let latest = prepared.latest_location();
    stage_authenticated_range(client, prepared, &mut batch)?;
    stage_watermark(client, latest, &mut batch)?;
    batch.commit(client.client()).await?;
    Ok(())
}

/// Stages consecutive current batch publications and the watermark at the last one's final
/// location, trusting each publication's own root as the expected current root.
#[allow(dead_code)]
pub fn stage_publications<F, U, const N: usize>(
    client: &exoware_sdk::PrefixedStoreClient,
    publications: &[Publication<F, commonware_cryptography::sha256::Digest, U, N>],
    batch: &mut exoware_sdk::StoreWriteBatch,
) -> Result<(), QmdbError>
where
    F: Graftable,
    U: Update,
    AnyOperation<F, U>: UploadOperation<F>,
{
    let mut latest = None;
    for publication in publications {
        let prepared = prepare_publication::<F, commonware_cryptography::Sha256, U, _, N>(
            publication,
            &publication.root,
            &Sequential,
        )?;
        latest = Some(prepared.latest_location());
        stage_authenticated_range(client, prepared, batch)?;
    }
    let latest = latest.expect("publications must not be empty");
    stage_watermark(client, latest, batch)
}

/// Uploads consecutive current batch publications and publishes the last one's final location.
#[allow(dead_code)]
pub async fn commit_publications<F, U, const N: usize>(
    client: &exoware_sdk::PrefixedStoreClient,
    publications: &[Publication<F, commonware_cryptography::sha256::Digest, U, N>],
) -> Result<(), QmdbError>
where
    F: Graftable,
    U: Update,
    AnyOperation<F, U>: UploadOperation<F>,
{
    let mut batch = exoware_sdk::StoreWriteBatch::new();
    stage_publications(client, publications, &mut batch)?;
    batch.commit(client.client()).await?;
    Ok(())
}

/// Re-decodes `publication` from its encoding, as a writer that deferred its upload would.
#[allow(dead_code)]
pub fn round_trip_publication<F, U, const N: usize>(
    publication: &Publication<F, commonware_cryptography::sha256::Digest, U, N>,
    operation: <AnyOperation<F, U> as Read>::Cfg,
) -> Publication<F, commonware_cryptography::sha256::Digest, U, N>
where
    F: Graftable,
    U: Update,
    AnyOperation<F, U>: UploadOperation<F>,
{
    let cfg = PublicationCfg {
        operation,
        operations: (..).into(),
        chunks: (..).into(),
        grafted_nodes: (..).into(),
    };
    Publication::decode_cfg(publication.encode(), &cfg).expect("publication must decode")
}

#[allow(dead_code)]
async fn health_handler() -> &'static str {
    "ok"
}

#[allow(dead_code)]
pub async fn wait_for_health(base: &str) {
    let url = format!("{base}/health");
    let client = reqwest::Client::new();
    for _ in 0..200 {
        if client
            .get(&url)
            .send()
            .await
            .ok()
            .is_some_and(|res| res.status().is_success())
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("qmdb server did not become ready at {url}");
}

/// Binds a service and health endpoint to an ephemeral local port.
#[allow(dead_code)]
pub async fn spawn_connect_service<S>(service: S) -> (tokio::task::JoinHandle<()>, String)
where
    S: tower::Service<axum::extract::Request, Error = Infallible> + Clone + Send + Sync + 'static,
    S::Response: axum::response::IntoResponse,
    S::Future: Send + 'static,
{
    let app = Router::new()
        .route("/health", get(health_handler))
        .fallback_service(service);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind qmdb server")
        .tap_io(set_tcp_nodelay);
    let port = listener.local_addr().expect("local addr").port();
    let url = format!("http://127.0.0.1:{port}");
    let handle = tokio::spawn(async move {
        let _ =
            exoware_server::ingest::transport::serve(listener, app, std::future::pending()).await;
    });
    wait_for_health(&url).await;
    (handle, url)
}

/// Update-index rows are keyed by this family byte.
const UPDATE_FAMILY: u8 = 0x1;
/// Operation rows are keyed by this family byte.
#[allow(dead_code)]
pub const OPERATION_FAMILY: u8 = 0x4;

/// Makes the next `GetMany` and the next range read of one key family wait for
/// each other: each is held until the other has also started. Reads sent
/// concurrently both proceed; reads sent one after the other deadlock, so a
/// test that times out proves the code under test does not overlap them.
struct OverlapGate {
    barrier: std::sync::Arc<tokio::sync::Barrier>,
    range_family: u8,
    get_many_pending: bool,
    range_pending: bool,
}

/// A simulator store that records which current-state rows queries read.
pub struct CountingQuery {
    store: std::sync::Arc<exoware_simulator::RocksStore>,
    /// Bitmap chunk indexes whose rows were scanned.
    pub bitmap_chunks: std::sync::Mutex<std::collections::BTreeSet<u64>>,
    /// Update-index range scans started.
    pub update_scans: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    /// Update-index rows handed to the server.
    pub update_rows: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    /// Store requests of each kind.
    pub calls: std::sync::Mutex<StoreCalls>,
    overlap: std::sync::Mutex<Option<OverlapGate>>,
    /// Wait before answering each query.
    pub delay: std::sync::Mutex<std::time::Duration>,
}

/// Store requests served by a [`CountingQuery`], by kind.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StoreCalls {
    pub get: usize,
    pub get_many: usize,
    pub range: usize,
    /// `RangeMany` requests, each counted once whatever its number of ranges.
    pub range_many: usize,
}

impl CountingQuery {
    async fn apply_delay(&self) {
        let delay = *self.delay.lock().unwrap();

        // A zero sleep still waits for a timer tick.
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
    }

    /// Record a scan that starts at `start`. Returns the update-row counter when it scans the
    /// update index.
    fn record_scan(&self, start: &[u8]) -> Option<std::sync::Arc<std::sync::atomic::AtomicUsize>> {
        // A chunk row key is the chunk family byte, the u64 chunk index, then the u64 boundary location
        if start.first() == Some(&exoware_qmdb::CHUNK_FAMILY) && start.len() == 17 {
            self.bitmap_chunks
                .lock()
                .unwrap()
                .insert(u64::from_be_bytes(start[1..9].try_into().unwrap()));
        }
        (start.first() == Some(&UPDATE_FAMILY)).then(|| {
            self.update_scans
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.update_rows.clone()
        })
    }

    /// Reset the update-index counters.
    #[allow(dead_code)]
    pub fn reset_update_reads(&self) {
        self.update_scans
            .store(0, std::sync::atomic::Ordering::Relaxed);
        self.update_rows
            .store(0, std::sync::atomic::Ordering::Relaxed);
    }

    /// Require the next `GetMany` and the next range read of `range_family` to
    /// be in flight at the same time; a test fails by timing out if they are not.
    #[allow(dead_code)]
    pub fn require_overlap(&self, range_family: u8) {
        *self.overlap.lock().unwrap() = Some(OverlapGate {
            barrier: std::sync::Arc::new(tokio::sync::Barrier::new(2)),
            range_family,
            get_many_pending: true,
            range_pending: true,
        });
    }

    /// The overlap barrier, if `is_get_many` or `range_family` is the next gated read.
    fn overlap_barrier(
        &self,
        is_get_many: bool,
        range_family: Option<u8>,
    ) -> Option<std::sync::Arc<tokio::sync::Barrier>> {
        let mut gate = self.overlap.lock().unwrap();
        let gate = gate.as_mut()?;
        let pending = if is_get_many {
            &mut gate.get_many_pending
        } else if range_family == Some(gate.range_family) {
            &mut gate.range_pending
        } else {
            return None;
        };
        std::mem::take(pending).then(|| gate.barrier.clone())
    }

    /// Store requests since the last call, resetting the count.
    #[allow(dead_code)]
    pub fn take_calls(&self) -> StoreCalls {
        std::mem::take(&mut *self.calls.lock().unwrap())
    }

    /// Update-index `(scans, rows)` read since the last reset.
    #[allow(dead_code)]
    pub fn update_reads(&self) -> (usize, usize) {
        (
            self.update_scans.load(std::sync::atomic::Ordering::Relaxed),
            self.update_rows.load(std::sync::atomic::Ordering::Relaxed),
        )
    }
}

/// Counts the update-index rows a scan hands to the server.
pub struct CountingScan {
    inner: <exoware_simulator::RocksStore as exoware_server::Query>::RangeCursor,
    update_rows: Option<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
}

impl exoware_server::BatchCursor for CountingScan {
    type Item = exoware_server::RangeRow;
    async fn next_batch(
        self,
        request: exoware_server::BatchRequest,
    ) -> Result<exoware_server::Batch<Self>, String> {
        let exoware_server::Batch { items, extra, next } = self.inner.next_batch(request).await?;
        if let Some(rows) = &self.update_rows {
            rows.fetch_add(items.len(), std::sync::atomic::Ordering::Relaxed);
        }
        Ok(exoware_server::Batch {
            items,
            extra,
            next: next.map(|inner| Self {
                inner,
                update_rows: self.update_rows,
            }),
        })
    }
}

impl exoware_server::Sequence for CountingQuery {
    fn current_sequence(&self) -> u64 {
        exoware_server::Sequence::current_sequence(self.store.as_ref())
    }
}

impl exoware_server::Query for CountingQuery {
    type RangeCursor = CountingScan;
    type LookupCursor = <exoware_simulator::RocksStore as exoware_server::Query>::LookupCursor;

    async fn get(
        &self,
        key: bytes::Bytes,
    ) -> Result<exoware_server::QueryResult<Option<bytes::Bytes>>, String> {
        self.calls.lock().unwrap().get += 1;
        self.apply_delay().await;
        exoware_server::Query::get(self.store.as_ref(), key).await
    }

    async fn get_many(
        &self,
        keys: Vec<bytes::Bytes>,
    ) -> Result<exoware_server::AtSequence<Self::LookupCursor>, String> {
        self.calls.lock().unwrap().get_many += 1;
        self.apply_delay().await;
        if let Some(barrier) = self.overlap_barrier(true, None) {
            barrier.wait().await;
        }
        exoware_server::Query::get_many(self.store.as_ref(), keys).await
    }

    async fn range(
        &self,
        spec: exoware_server::RangeSpec,
    ) -> Result<exoware_server::AtSequence<Self::RangeCursor>, String> {
        self.calls.lock().unwrap().range += 1;
        self.apply_delay().await;
        if let Some(barrier) = self.overlap_barrier(false, spec.start.first().copied()) {
            barrier.wait().await;
        }
        let update_rows = self.record_scan(&spec.start);
        let result = exoware_server::Query::range(self.store.as_ref(), spec).await?;
        Ok(exoware_server::AtSequence {
            value: CountingScan {
                inner: result.value,
                update_rows,
            },
            sequence_number: result.sequence_number,
        })
    }

    async fn range_many(
        &self,
        ranges: Vec<exoware_server::RangeSpec>,
    ) -> Result<exoware_server::AtSequence<Vec<Self::RangeCursor>>, String> {
        self.calls.lock().unwrap().range_many += 1;
        self.apply_delay().await;
        let update_rows = ranges
            .iter()
            .map(|range| self.record_scan(&range.start))
            .collect::<Vec<_>>();
        let result = exoware_server::Query::range_many(self.store.as_ref(), ranges).await?;
        Ok(exoware_server::AtSequence {
            value: result
                .value
                .into_iter()
                .zip(update_rows)
                .map(|(inner, update_rows)| CountingScan { inner, update_rows })
                .collect(),
            sequence_number: result.sequence_number,
        })
    }
}

/// The rows `range` selects from `rows`, in its traversal order and up to its limit.
#[allow(dead_code)]
pub fn rows_in_range(
    rows: &std::collections::BTreeMap<bytes::Bytes, bytes::Bytes>,
    range: &exoware_server::RangeSpec,
) -> Vec<(bytes::Bytes, bytes::Bytes)> {
    let mut selected = rows
        .range(range.start.clone()..)
        .take_while(|(key, _)| range.end.is_empty() || *key <= &range.end)
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect::<Vec<_>>();
    if range.mode == exoware_server::RangeMode::Reverse {
        selected.reverse();
    }
    selected.truncate(range.limit);
    selected
}

/// A store whose queries go through a [`CountingQuery`].
#[allow(dead_code)]
pub async fn counting_store() -> (
    std::sync::Arc<CountingQuery>,
    StoreClient,
    [tokio::task::JoinHandle<()>; 2],
) {
    let store = std::sync::Arc::new(
        exoware_simulator::RocksStore::open_owned(tempfile::tempdir().unwrap(), None).unwrap(),
    );
    let query = std::sync::Arc::new(CountingQuery {
        store: store.clone(),
        bitmap_chunks: Default::default(),
        update_scans: Default::default(),
        update_rows: Default::default(),
        calls: Default::default(),
        overlap: Default::default(),
        delay: Default::default(),
    });
    let (store_server, store_url) = spawn_connect_service(exoware_server::connect_stack(
        exoware_server::AppState::new(store),
    ))
    .await;
    let (query_server, query_url) = spawn_connect_service(exoware_server::query_service(
        exoware_server::QueryState::new(query.clone()),
    ))
    .await;
    let store_client = StoreClient::builder()
        .url(&store_url)
        .query_url(&query_url)
        .build()
        .unwrap();
    (query, store_client, [store_server, query_server])
}

#[allow(dead_code)]
pub fn operation_log_rpc_client(base: &str) -> OperationLogServiceClient<PreferZstdHttpClient> {
    OperationLogServiceClient::new(
        PreferZstdHttpClient::plaintext(),
        ClientConfig::new(base.parse().expect("qmdb uri")),
    )
}

#[allow(dead_code)]
pub fn trusted_root<D: Digest, F: commonware_storage::merkle::Family>(
    root: D,
) -> impl FnOnce(commonware_storage::merkle::Location<F>) -> Result<D, QmdbError> {
    move |_| Ok(root)
}

/// An `OperationLogService` impl that yields one caller-supplied
/// `SubscribeResponse`
/// and then closes. Used to feed tampered proofs into the validated client.
#[derive(Clone)]
pub struct StaticOperationLogService {
    pub subscribe_response: SubscribeResponse,
}

impl OperationLogService for StaticOperationLogService {
    async fn get_operation_range(
        &self,
        _ctx: Context,
        _request: ServiceRequest<'_, GetOperationRangeRequest>,
    ) -> connectrpc::ServiceResult<GetOperationRangeResponse> {
        Err(ConnectError::new(
            ErrorCode::Unimplemented,
            "not implemented",
        ))
    }

    async fn get_operations(
        &self,
        _ctx: Context,
        _request: ServiceRequest<'_, GetOperationsRequest>,
    ) -> connectrpc::ServiceResult<GetOperationsResponse> {
        Err(ConnectError::new(
            ErrorCode::Unimplemented,
            "not implemented",
        ))
    }

    fn subscribe(
        &self,
        _ctx: Context,
        _request: ServiceRequest<'_, SubscribeRequest>,
    ) -> impl std::future::Future<
        Output = connectrpc::ServiceResult<connectrpc::ServiceStream<SubscribeResponse>>,
    > + Send {
        let response = self.subscribe_response.clone();
        async move {
            Ok(connectrpc::Response::stream(futures::stream::iter([Ok(
                response,
            )])))
        }
    }
}

/// An `OperationLogService` impl that returns one caller-supplied
/// `GetOperationRangeResponse`. Used to feed tampered range proofs into the
/// validated client.
#[derive(Clone)]
pub struct StaticOperationRangeService {
    pub operation_range_response: GetOperationRangeResponse,
}

impl OperationLogService for StaticOperationRangeService {
    async fn get_operation_range(
        &self,
        _ctx: Context,
        _request: ServiceRequest<'_, GetOperationRangeRequest>,
    ) -> connectrpc::ServiceResult<GetOperationRangeResponse> {
        connectrpc::Response::ok(self.operation_range_response.clone())
    }

    async fn get_operations(
        &self,
        _ctx: Context,
        _request: ServiceRequest<'_, GetOperationsRequest>,
    ) -> connectrpc::ServiceResult<GetOperationsResponse> {
        Err(ConnectError::new(
            ErrorCode::Unimplemented,
            "not implemented",
        ))
    }

    async fn subscribe(
        &self,
        _ctx: Context,
        _request: ServiceRequest<'_, SubscribeRequest>,
    ) -> connectrpc::ServiceResult<connectrpc::ServiceStream<SubscribeResponse>> {
        Err(ConnectError::new(
            ErrorCode::Unimplemented,
            "not implemented",
        ))
    }
}

/// An `OperationLogService` impl that returns one caller-supplied
/// `GetOperationsResponse`. Used to feed tampered multi-proofs into the
/// validated client.
#[derive(Clone)]
pub struct StaticOperationsService {
    pub operations_response: GetOperationsResponse,
}

impl OperationLogService for StaticOperationsService {
    async fn get_operation_range(
        &self,
        _ctx: Context,
        _request: ServiceRequest<'_, GetOperationRangeRequest>,
    ) -> connectrpc::ServiceResult<GetOperationRangeResponse> {
        Err(ConnectError::new(
            ErrorCode::Unimplemented,
            "not implemented",
        ))
    }

    async fn get_operations(
        &self,
        _ctx: Context,
        _request: ServiceRequest<'_, GetOperationsRequest>,
    ) -> connectrpc::ServiceResult<GetOperationsResponse> {
        connectrpc::Response::ok(self.operations_response.clone())
    }

    async fn subscribe(
        &self,
        _ctx: Context,
        _request: ServiceRequest<'_, SubscribeRequest>,
    ) -> connectrpc::ServiceResult<connectrpc::ServiceStream<SubscribeResponse>> {
        Err(ConnectError::new(
            ErrorCode::Unimplemented,
            "not implemented",
        ))
    }
}

#[allow(dead_code)]
pub async fn spawn_static_operations_service(
    service: StaticOperationsService,
) -> (tokio::task::JoinHandle<()>, String) {
    spawn_connect_service(
        ConnectRpcService::new(OperationLogServiceServer::new(service))
            .with_compression(exoware_sdk::connect_compression_registry()),
    )
    .await
}

#[allow(dead_code)]
pub async fn spawn_static_operation_log_service(
    service: StaticOperationLogService,
) -> (tokio::task::JoinHandle<()>, String) {
    spawn_connect_service(
        ConnectRpcService::new(OperationLogServiceServer::new(service))
            .with_compression(exoware_sdk::connect_compression_registry()),
    )
    .await
}

#[allow(dead_code)]
pub async fn spawn_static_operation_range_service(
    service: StaticOperationRangeService,
) -> (tokio::task::JoinHandle<()>, String) {
    spawn_connect_service(
        ConnectRpcService::new(OperationLogServiceServer::new(service))
            .with_compression(exoware_sdk::connect_compression_registry()),
    )
    .await
}

#[allow(dead_code)]
pub fn tamper_subscribe_response(mut response: SubscribeResponse) -> SubscribeResponse {
    if let Some(proof) = response.proof.as_option_mut() {
        let mut bytes = proof.proof.to_vec();
        bytes[0] ^= 0x01;
        proof.proof = bytes.into();
    }
    response
}
