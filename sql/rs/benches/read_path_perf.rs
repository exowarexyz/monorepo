//! Run serially with the same fixture on each revision. Planning includes SQL parsing and
//! optimization. Execution resets native operator state, reuses the physical plan, and includes
//! loopback HTTP/2 Store RPCs on a persistent connection. Allocation
//! profiles include both client and in-process server work. Backend counters measure fetched key
//! and value bytes, while body counters measure encoded Connect traffic without HTTP headers.
//! SQL RPC cases include protobuf response decoding, but not client-side result materialization.

mod support;

use axum::{
    body::Body,
    extract::{Request, State},
    middleware::Next,
    response::Response,
    serve::{Listener, ListenerExt},
    Router,
};
use bytes::Bytes;
use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion};
use datafusion::{
    arrow::{array::Int64Array, datatypes::DataType, record_batch::RecordBatch},
    common::ScalarValue,
    physical_plan::{collect, displayable, execution_plan::reset_plan_states, ExecutionPlan},
};
use exoware_sdk::{transport::set_tcp_nodelay, StoreClient};
use exoware_server::{
    AtSequence, Batch, BatchCursor, BatchRequest, Ingest, IngestState, PutError, PutInput, Query,
    QueryExtra, QueryResult, QueryState, RangeRow, RangeSpec, Sequence,
};
use exoware_sql::{
    proto::sql::v1::{QueryRequest, ServiceClient},
    CellValue, IndexSpec, KvSchema, SqlContext, TableColumnConfig,
};
use http_body::{Body as HttpBody, Frame, SizeHint};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    collections::BTreeMap,
    ops::Bound::{Included, Unbounded},
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
    task::{Context, Poll},
};
use tokio::runtime::Runtime;

static COUNT_ALLOCATIONS: AtomicBool = AtomicBool::new(false);
static ALLOC_CALLS: AtomicU64 = AtomicU64::new(0);
static ALLOC_BYTES: AtomicU64 = AtomicU64::new(0);

struct CountingAllocator;

fn count_allocation(size: usize) {
    if COUNT_ALLOCATIONS.load(Ordering::Relaxed) {
        ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(size as u64, Ordering::Relaxed);
    }
}

#[global_allocator]
static GLOBAL_ALLOCATOR: CountingAllocator = CountingAllocator;

// SAFETY: Every method passes its arguments unchanged to `System`, which upholds the
// `GlobalAlloc` contract. The bookkeeping only updates atomics and never allocates.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count_allocation(layout.size());
        // SAFETY: The caller's guarantees for `layout` pass straight through.
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        count_allocation(layout.size());
        // SAFETY: The caller's guarantees for `layout` pass straight through.
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: The caller's guarantees for `ptr` and `layout` pass straight through.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        count_allocation(new_size);
        // SAFETY: The caller's guarantees for `ptr`, `layout` and `new_size` pass straight through.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[derive(Default)]
struct Traffic {
    get: AtomicU64,
    get_many: AtomicU64,
    range: AtomicU64,
    reduce: AtomicU64,
    lookup_keys: AtomicU64,
    backend_rows: AtomicU64,
    backend_bytes: AtomicU64,
    request_body_bytes: Arc<AtomicU64>,
    response_body_bytes: Arc<AtomicU64>,
    sql_request_body_bytes: Arc<AtomicU64>,
    sql_response_body_bytes: Arc<AtomicU64>,
}

impl Traffic {
    fn start_profile(&self) {
        for counter in [
            &self.get,
            &self.get_many,
            &self.range,
            &self.reduce,
            &self.lookup_keys,
            &self.backend_rows,
            &self.backend_bytes,
            &self.request_body_bytes,
            &self.response_body_bytes,
            &self.sql_request_body_bytes,
            &self.sql_response_body_bytes,
        ] {
            counter.store(0, Ordering::Relaxed);
        }
        ALLOC_CALLS.store(0, Ordering::Relaxed);
        ALLOC_BYTES.store(0, Ordering::Relaxed);
        COUNT_ALLOCATIONS.store(true, Ordering::Relaxed);
    }
    fn profile(&self, name: &str, phase: &str) {
        COUNT_ALLOCATIONS.store(false, Ordering::Relaxed);
        println!(
            "READ_PATH_PROFILE {}",
            serde_json::json!({
                "case": name, "phase": phase,
                "allocation_calls": ALLOC_CALLS.load(Ordering::Relaxed),
                "allocation_bytes": ALLOC_BYTES.load(Ordering::Relaxed),
                "get": self.get.load(Ordering::Relaxed),
                "get_many": self.get_many.load(Ordering::Relaxed),
                "range": self.range.load(Ordering::Relaxed),
                "reduce": self.reduce.load(Ordering::Relaxed),
                "lookup_keys": self.lookup_keys.load(Ordering::Relaxed),
                "backend_rows": self.backend_rows.load(Ordering::Relaxed),
                "backend_bytes": self.backend_bytes.load(Ordering::Relaxed),
                "request_body_bytes": self.request_body_bytes.load(Ordering::Relaxed),
                "response_body_bytes": self.response_body_bytes.load(Ordering::Relaxed),
                "sql_request_body_bytes": self.sql_request_body_bytes.load(Ordering::Relaxed),
                "sql_response_body_bytes": self.sql_response_body_bytes.load(Ordering::Relaxed),
            })
        );
    }
    fn returned(&self, key: &Bytes, value: &Bytes) {
        self.backend_rows.fetch_add(1, Ordering::Relaxed);
        self.backend_bytes
            .fetch_add((key.len() + value.len()) as u64, Ordering::Relaxed);
    }
}

// Encoded Connect bodies after compression, excluding HTTP headers and transport overhead
struct MeasuredBody {
    inner: Body,
    bytes: Arc<AtomicU64>,
}

impl HttpBody for MeasuredBody {
    type Data = Bytes;
    type Error = axum::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let frame = Pin::new(&mut self.inner).poll_frame(cx);
        if let Poll::Ready(Some(Ok(frame))) = &frame {
            if let Some(data) = frame.data_ref() {
                self.bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
            }
        }
        frame
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

async fn measure_traffic(
    State((traffic, sql)): State<(Arc<Traffic>, bool)>,
    request: Request,
    next: Next,
) -> Response {
    match request.uri().path().rsplit('/').next() {
        Some("Get") => {
            traffic.get.fetch_add(1, Ordering::Relaxed);
        }
        Some("GetMany") => {
            traffic.get_many.fetch_add(1, Ordering::Relaxed);
        }
        Some("Range" | "RangeMany") => {
            traffic.range.fetch_add(1, Ordering::Relaxed);
        }
        Some("Reduce" | "ReduceMany") => {
            traffic.reduce.fetch_add(1, Ordering::Relaxed);
        }
        _ => {}
    }
    let (request_bytes, response_bytes) = if sql {
        (
            &traffic.sql_request_body_bytes,
            &traffic.sql_response_body_bytes,
        )
    } else {
        (&traffic.request_body_bytes, &traffic.response_body_bytes)
    };
    let (parts, body) = request.into_parts();
    let request = Request::from_parts(
        parts,
        Body::new(MeasuredBody {
            inner: body,
            bytes: request_bytes.clone(),
        }),
    );
    let response = next.run(request).await;
    let (parts, body) = response.into_parts();
    Response::from_parts(
        parts,
        Body::new(MeasuredBody {
            inner: body,
            bytes: response_bytes.clone(),
        }),
    )
}

/// The fixture's rows, shared with the cursors that read them.
type Rows = Arc<Mutex<BTreeMap<Bytes, Bytes>>>;

#[derive(Default)]
struct Backend {
    kv: Rows,
    sequence: AtomicU64,
    traffic: Arc<Traffic>,
}

impl Sequence for Backend {
    fn current_sequence(&self) -> u64 {
        self.sequence.load(Ordering::Relaxed)
    }
}

impl Ingest for Backend {
    async fn put(&self, input: &mut PutInput) -> Result<u64, PutError> {
        let mut kvs = Vec::new();
        while let Some(chunk) = input
            .next_batch(exoware_server::ingest::DecodeBuffers::default())
            .await?
        {
            kvs.extend(
                chunk.entries().map(|(key, value)| {
                    (Bytes::copy_from_slice(key), Bytes::copy_from_slice(value))
                }),
            );
        }
        input.finish().await?;
        input.check_deadline()?;

        let mut kv = self.kv.lock().unwrap();
        kv.extend(kvs);
        let sequence = self.sequence.fetch_add(1, Ordering::Relaxed) + 1;
        if let Some(notifier) = input.notifier() {
            notifier.advance(sequence);
        }
        Ok(sequence)
    }
}

struct Cursor {
    rows: std::vec::IntoIter<(Bytes, Bytes)>,
    /// Defer copying a grouped range's rows until the first pull. This models
    /// a backend that plans only the ranges the caller actually reads.
    pending: Option<(Rows, exoware_server::RangeSpec)>,
    traffic: Arc<Traffic>,
}

/// The rows of one range, copied out of the map.
fn range_rows(
    kv: &BTreeMap<Bytes, Bytes>,
    start: &Bytes,
    end: &Bytes,
    limit: usize,
    forward: bool,
) -> Vec<(Bytes, Bytes)> {
    let bounds = (
        Included(start),
        if end.is_empty() {
            Unbounded
        } else {
            Included(end)
        },
    );
    let rows = kv
        .range::<Bytes, _>(bounds)
        .map(|(key, value)| (key.clone(), value.clone()));
    if forward {
        rows.take(limit).collect()
    } else {
        rows.rev().take(limit).collect()
    }
}

impl BatchCursor for Cursor {
    type Item = RangeRow;
    async fn next_batch(mut self, request: BatchRequest) -> Result<Batch<Self>, String> {
        if let Some((kv, range)) = self.pending.take() {
            let kv = kv.lock().unwrap();
            self.rows = range_rows(
                &kv,
                &range.start,
                &range.end,
                range.limit,
                range.mode == exoware_server::RangeMode::Forward,
            )
            .into_iter();
        }
        let items = support::take_rows(&mut self.rows, request);
        for (key, value) in &items {
            self.traffic.returned(key, value);
        }
        Ok(Batch {
            items,
            next: (self.rows.len() != 0).then_some(self),
            extra: QueryExtra::new(),
        })
    }
}

impl Query for Backend {
    type RangeCursor = Cursor;
    type LookupCursor = exoware_server::VecLookupCursor;
    async fn get(&self, key: Bytes) -> Result<QueryResult<Option<Bytes>>, String> {
        self.traffic.lookup_keys.fetch_add(1, Ordering::Relaxed);
        let kv = self.kv.lock().unwrap();
        let sequence_number = self.current_sequence();
        let value = kv.get(&key).cloned();
        if let Some(value) = &value {
            self.traffic.returned(&key, value);
        }
        Ok(QueryResult {
            value,
            sequence_number,
            extra: QueryExtra::new(),
        })
    }
    async fn get_many(
        &self,
        keys: Vec<Bytes>,
    ) -> Result<exoware_server::AtSequence<Self::LookupCursor>, String> {
        self.traffic
            .lookup_keys
            .fetch_add(keys.len() as u64, Ordering::Relaxed);
        let kv = self.kv.lock().unwrap();
        let sequence_number = self.current_sequence();
        let rows = keys
            .into_iter()
            .map(|key| {
                let value = kv.get(&key).cloned();
                if let Some(value) = &value {
                    self.traffic.returned(&key, value);
                }
                (key, value)
            })
            .collect();
        Ok(exoware_server::AtSequence {
            value: exoware_server::VecLookupCursor::new(rows, QueryExtra::new()),
            sequence_number,
        })
    }
    async fn range_many(
        &self,
        ranges: Vec<exoware_server::RangeSpec>,
    ) -> Result<exoware_server::AtSequence<Vec<Self::RangeCursor>>, String> {
        // Test data only changes between queries, so each cursor reads the same state when
        // it first pulls. ReduceMany reaches this through the server.
        let sequence_number = self.current_sequence();
        let scans = ranges
            .into_iter()
            .map(|range| Cursor {
                rows: Vec::new().into_iter(),
                pending: Some((self.kv.clone(), range)),
                traffic: self.traffic.clone(),
            })
            .collect();
        Ok(exoware_server::AtSequence {
            value: scans,
            sequence_number,
        })
    }

    async fn range(&self, spec: RangeSpec) -> Result<AtSequence<Cursor>, String> {
        let RangeSpec {
            start,
            end,
            limit,
            mode,
        } = spec;
        let forward = mode == exoware_server::RangeMode::Forward;
        let kv = self.kv.lock().unwrap();
        let sequence_number = self.current_sequence();
        let rows = range_rows(&kv, &start, &end, limit, forward);
        Ok(AtSequence {
            value: Cursor {
                rows: rows.into_iter(),
                pending: None,
                traffic: self.traffic.clone(),
            },
            sequence_number,
        })
    }
}

struct Fixture {
    runtime: Runtime,
    ctx: SqlContext,
    sql_client: ServiceClient<connectrpc::client::HttpClient>,
    traffic: Arc<Traffic>,
    servers: Vec<tokio::task::JoinHandle<()>>,
}

/// Worker threads of the multi-thread fixture, fixed so runs on different machines compare.
const MULTI_THREAD_WORKERS: usize = 8;
/// DataFusion partitions of the SQL session, fixed so runs on different machines compare.
const TARGET_PARTITIONS: usize = 16;
/// Rows in each Z-order table.
const ZORDER_ROWS: i64 = 8192;

impl Drop for Fixture {
    fn drop(&mut self) {
        for server in &self.servers {
            server.abort();
        }
    }
}

impl Fixture {
    /// Client and in-process server on one runtime thread, so profiles see every allocation.
    fn new() -> Self {
        Self::on(
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap(),
        )
    }

    /// Client and server on a multi-thread runtime, as in production binaries. The Store then
    /// runs Reduce requests and ReduceMany reductions on several cores.
    fn multi_thread() -> Self {
        Self::on(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(MULTI_THREAD_WORKERS)
                .enable_all()
                .build()
                .unwrap(),
        )
    }

    /// A fixture whose client and in-process server run on `runtime`.
    fn on(runtime: tokio::runtime::Runtime) -> Self {
        let backend = Arc::new(Backend::default());
        let traffic = backend.traffic.clone();
        let app = Router::new()
            .route_service(
                "/log.ingest.v1.Service/Put",
                exoware_server::ingest_service(IngestState::new(backend.clone())),
            )
            .fallback_service(exoware_server::query_service(QueryState::new(backend)))
            .layer(axum::middleware::from_fn_with_state(
                (traffic.clone(), false),
                measure_traffic,
            ));
        let listener = runtime
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .unwrap()
            .tap_io(set_tcp_nodelay);
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = runtime.spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = StoreClient::builder()
            .url(&url)
            .client_transport(connectrpc::client::HttpClient::plaintext_http2_only())
            .build()
            .unwrap();
        let mut schema = KvSchema::new(client.unprefixed());
        for name in ["orders", "covered_orders", "text_orders"] {
            let mut indexes = vec![
                IndexSpec::lexicographic("status_idx", vec!["status".into()])
                    .unwrap()
                    .with_cover_columns(vec!["amount_cents".into()]),
            ];
            if name == "covered_orders" {
                indexes.push(
                    IndexSpec::lexicographic(
                        "status_amount_idx",
                        vec!["status".into(), "amount_cents".into()],
                    )
                    .unwrap()
                    .with_cover_columns(vec!["payload".into()]),
                );
            }
            schema = schema
                .table(
                    name,
                    vec![
                        TableColumnConfig::new(
                            "id",
                            if name == "text_orders" {
                                DataType::Utf8
                            } else {
                                DataType::Int64
                            },
                            false,
                        ),
                        TableColumnConfig::new("status", DataType::Utf8, false),
                        TableColumnConfig::new("amount_cents", DataType::Int64, false),
                        TableColumnConfig::new("payload", DataType::Utf8, false),
                    ],
                    vec!["id".into()],
                    indexes,
                )
                .unwrap();
        }
        // Z-order tables, whose range predicates decode single fields out of each index key.
        for (name, second, second_kind) in [
            ("zorder_points", "y", DataType::Int64),
            ("zorder_flags", "flag", DataType::Boolean),
        ] {
            schema = schema
                .table(
                    name,
                    vec![
                        TableColumnConfig::new("x", DataType::Int64, false),
                        TableColumnConfig::new(second, second_kind, false),
                        TableColumnConfig::new("id", DataType::Int64, false),
                        TableColumnConfig::new("value", DataType::Int64, false),
                    ],
                    vec!["id".into()],
                    vec![IndexSpec::z_order("z_idx", vec!["x".into(), second.into()])
                        .unwrap()
                        .with_cover_columns(vec!["value".into()])],
                )
                .unwrap();
        }
        runtime.block_on(async {
            let mut writer = schema.batch_writer();
            for i in 0..ZORDER_ROWS {
                let row = |x, second| {
                    vec![
                        CellValue::Int64(x),
                        second,
                        CellValue::Int64(i),
                        CellValue::Int64(i * 10),
                    ]
                };
                writer
                    .insert("zorder_points", row(i % 128, CellValue::Int64(i / 128)))
                    .unwrap();
                writer
                    .insert(
                        "zorder_flags",
                        row(i - ZORDER_ROWS / 2, CellValue::Boolean(i % 7 != 0)),
                    )
                    .unwrap();
            }
            for name in ["orders", "covered_orders", "text_orders"] {
                for i in 0..6000i64 {
                    writer
                        .insert(
                            name,
                            vec![
                                if name == "text_orders" {
                                    CellValue::Utf8(format!("order{i:05}"))
                                } else {
                                    CellValue::Int64(i)
                                },
                                CellValue::Utf8(if i % 2 == 0 { "open" } else { "closed" }.into()),
                                CellValue::Int64(i * 10),
                                CellValue::Utf8(format!("row{i:05}-{}", "x".repeat(256))),
                            ],
                        )
                        .unwrap();
                }
            }
            writer.flush().await.unwrap();
        });
        let sql_server = Arc::new(exoware_sql::SqlServer::new(schema).unwrap());
        let ctx = sql_server.context().clone();
        // Fixed so runs compare across machines. Before ReduceMany, SQL kept this many Reduce
        // requests in flight per aggregate, and it matches the Store's default ReduceMany
        // concurrency.
        runtime.block_on(async {
            ctx.datafusion()
                .sql(&format!(
                    "SET datafusion.execution.target_partitions = {TARGET_PARTITIONS}"
                ))
                .await
                .unwrap()
                .collect()
                .await
                .unwrap();
        });
        assert_eq!(
            ctx.datafusion().state().config().target_partitions(),
            TARGET_PARTITIONS
        );
        let app = Router::new()
            .fallback_service(exoware_sql::sql_stack(sql_server))
            .layer(axum::middleware::from_fn_with_state(
                (traffic.clone(), true),
                measure_traffic,
            ));
        let listener = runtime
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .unwrap()
            .tap_io(set_tcp_nodelay);
        let sql_uri = format!("http://{}", listener.local_addr().unwrap());
        let sql_server = runtime.spawn(async move { axum::serve(listener, app).await.unwrap() });
        let sql_client = ServiceClient::new(
            connectrpc::client::HttpClient::plaintext_http2_only(),
            connectrpc::client::ClientConfig::new(sql_uri.parse().unwrap())
                .with_compression(exoware_sdk::connect_compression_registry())
                .with_default_header("accept-encoding", "zstd, gzip")
                .with_default_max_message_size(256 * 1024 * 1024),
        );
        Self {
            runtime,
            ctx,
            sql_client,
            traffic,
            servers: vec![server, sql_server],
        }
    }
    fn plan(&self, sql: &str) -> Arc<dyn ExecutionPlan> {
        self.runtime.block_on(async {
            self.ctx
                .sql(sql)
                .await
                .unwrap()
                .create_physical_plan()
                .await
                .unwrap()
        })
    }
    fn collect(&self, plan: Arc<dyn ExecutionPlan>) -> Vec<RecordBatch> {
        let plan = reset_plan_states(plan).unwrap();
        self.runtime
            .block_on(collect(plan, self.ctx.datafusion().task_ctx()))
            .unwrap()
    }

    fn execute(&self, plan: Arc<dyn ExecutionPlan>) -> usize {
        self.collect(plan).iter().map(RecordBatch::num_rows).sum()
    }

    fn query_rpc(&self, sql: &str) {
        self.runtime.block_on(async {
            std::hint::black_box(
                self.sql_client
                    .query(QueryRequest {
                        sql: sql.into(),
                        ..Default::default()
                    })
                    .await
                    .unwrap(),
            );
        });
    }
}

fn in_list_intersection(c: &mut Criterion, fixture: &Fixture) {
    let mut group = c.benchmark_group("in_list_intersection");
    for (kind, table) in [("text", "text_orders"), ("int64", "orders")] {
        let literals = |ids: &[i64]| {
            ids.iter()
                .map(|i| match kind {
                    "text" => format!("'order{i:05}'"),
                    _ => i.to_string(),
                })
                .collect::<Vec<_>>()
                .join(",")
        };
        let mut bench =
            |left: &[i64], right: &[i64], adjacent: bool, expected: std::ops::Range<i64>| {
                // DataFusion folds the adjacent lists before they reach the provider.
                let (layout, middle) = if adjacent {
                    ("adjacent", "")
                } else {
                    ("intervening", " AND amount_cents > 1")
                };
                let id = BenchmarkId::new(
                    format!("{kind}_{layout}"),
                    format!("{}x{}", left.len(), right.len()),
                );
                let sql = format!(
                    "SELECT amount_cents FROM {table} WHERE id IN ({}){middle} AND id IN ({})",
                    literals(left),
                    literals(right)
                );
                let query = || {
                    let plan = fixture.plan(&sql);
                    fixture
                        .runtime
                        .block_on(collect(plan, fixture.ctx.datafusion().task_ctx()))
                        .unwrap()
                };

                // Check the rows once here. Criterion calls the closure below for each warm-up
                // step and each sample.
                let mut amounts = Vec::new();
                for batch in query() {
                    let column = batch
                        .column(0)
                        .as_any()
                        .downcast_ref::<Int64Array>()
                        .unwrap();
                    amounts.extend_from_slice(column.values());
                }
                amounts.sort_unstable();
                assert_eq!(amounts, expected.map(|i| i * 10).collect::<Vec<_>>());

                group.bench_function(id, |b| b.iter(query));
            };

        for size in [16, 128, 512, 1024, 4096] {
            let left: Vec<_> = (0..size).collect();
            let right: Vec<_> = (size / 2..size + size / 2).rev().collect();
            bench(&left, &right, false, size / 2..size);
            if size == 4096 {
                bench(&left, &right, true, size / 2..size);
            }
        }

        // Four matches at the start of the long list favor early exits in a linear scan.
        let long: Vec<_> = (1..=4096).collect();
        let short = &long[..4];
        bench(short, &long, false, 1..5);
        bench(&long, short, false, 1..5);
    }
}

// Compare complete, unordered results once, outside the timing and allocation profiles.
fn check_zorder_results(name: &str, batches: &[RecordBatch]) {
    let point_ids =
        (0..ZORDER_ROWS).filter(|i| (16..112).contains(&(i % 128)) && (8..56).contains(&(i / 128)));
    let mut expected: Vec<Vec<i64>> = match name {
        "zorder_range_aggregate" => vec![vec![
            point_ids.clone().count() as i64,
            point_ids.sum::<i64>() * 10,
        ]],
        "zorder_covering_ids" => point_ids.map(|i| vec![i]).collect(),
        "zorder_covering_xy_id" => point_ids.map(|i| vec![i % 128, i / 128, i]).collect(),
        "zorder_covering_bool" => (0..ZORDER_ROWS)
            .filter(|i| (-3072..3072).contains(&(i - ZORDER_ROWS / 2)) && i % 7 != 0)
            .map(|i| vec![i])
            .collect(),
        _ => unreachable!("unknown Z-order benchmark {name}"),
    };
    let mut actual = Vec::new();
    for batch in batches {
        for row in 0..batch.num_rows() {
            let values = batch
                .columns()
                .iter()
                .map(|col| match ScalarValue::try_from_array(col, row).unwrap() {
                    ScalarValue::Int64(Some(v)) => v,
                    other => panic!("{name}: unexpected value {other:?}"),
                })
                .collect::<Vec<_>>();
            actual.push(values);
        }
    }
    expected.sort_unstable();
    actual.sort_unstable();
    assert_eq!(actual, expected, "{name}");
}

fn read_path_perf(c: &mut Criterion) {
    let fixture = Fixture::new();
    in_list_intersection(c, &fixture);
    let points = (0..257)
        .map(|i| (i * 20).to_string())
        .collect::<Vec<_>>()
        .join(",");
    let cases = [
        ("exact_cover", "SELECT id, amount_cents FROM orders WHERE status = 'open' AND amount_cents >= 0 LIMIT 1000".to_string(), 1000),
        ("residual_cover", "SELECT id, amount_cents FROM orders WHERE status = 'open' AND amount_cents % 100 = 0 LIMIT 25".to_string(), 25),
        ("residual_base_lookup", "SELECT payload FROM orders WHERE status = 'open' AND amount_cents % 100 = 0 LIMIT 25".to_string(), 25),
        ("numeric_points_257", format!("SELECT id, amount_cents FROM orders WHERE id IN ({points}) ORDER BY id DESC"), 257),
        ("string_points", "SELECT id FROM text_orders WHERE id IN ('order00000', 'order00100', 'order00500', 'missing') ORDER BY id DESC".to_string(), 3),
        ("covering_selection", "SELECT payload FROM covered_orders WHERE status = 'open' LIMIT 1000".to_string(), 1000),
        ("lookup_suffix_topk", "SELECT id, payload FROM orders WHERE status = 'open' ORDER BY id DESC LIMIT 10".to_string(), 10),
        ("covering_suffix_topk", "SELECT amount_cents, payload FROM covered_orders WHERE status = 'open' ORDER BY amount_cents DESC LIMIT 10".to_string(), 10),
        ("primary_topk", "SELECT id FROM orders ORDER BY id DESC LIMIT 10".to_string(), 10),
        ("primary_point_limit1", "SELECT payload FROM orders WHERE id = 42 LIMIT 1".to_string(), 1),
        ("residual_lookup_limit1", "SELECT payload FROM orders WHERE status = 'open' AND amount_cents % 100 = 0 LIMIT 1".to_string(), 1),
        ("distinct_limit1", "SELECT DISTINCT id FROM orders LIMIT 1".to_string(), 1),
        ("aggregate_fused", "SELECT COUNT(*), SUM(amount_cents), AVG(amount_cents), MIN(amount_cents), MAX(amount_cents) FROM orders WHERE status = 'open'".to_string(), 1),
        ("aggregate_scalar", "SELECT SUM(amount_cents) FROM orders WHERE id = 42".to_string(), 1),
        ("aggregate_grouped", "SELECT id, COUNT(*), SUM(amount_cents), AVG(amount_cents), MIN(amount_cents), MAX(amount_cents) FROM orders GROUP BY id".to_string(), 6000),
        ("aggregate_float_grouped", "SELECT status, COUNT(*), SUM(amount_cents::DOUBLE), AVG(amount_cents::DOUBLE), MIN(amount_cents::DOUBLE), MAX(amount_cents::DOUBLE) FROM orders GROUP BY status".to_string(), 2),
        ("aggregate_float_ranges", "SELECT status, COUNT(*), SUM(amount_cents::DOUBLE), AVG(amount_cents::DOUBLE), MIN(amount_cents::DOUBLE), MAX(amount_cents::DOUBLE) FROM orders WHERE id IN (0, 100, 200, 300, 400, 500, 600, 700) GROUP BY status".to_string(), 1),
        ("aggregate_expression", "SELECT LOWER(status), SUM((amount_cents + 10) * 2 - 5), AVG(amount_cents::DOUBLE / 1000) FROM orders GROUP BY LOWER(status)".to_string(), 2),
        ("aggregate_expression_point", "SELECT SUM((amount_cents + 10) * 2 - 5) FROM orders WHERE id = 42".to_string(), 1),
        ("aggregate_cast_point", "SELECT SUM(amount_cents::DOUBLE) FROM orders WHERE id = 42".to_string(), 1),
        ("aggregate_expression_filtered", "SELECT SUM((amount_cents + 10) * 2 - 5) FROM orders WHERE status = 'open' AND amount_cents >= 59960".to_string(), 1),
        ("aggregate_variable_division", "SELECT status, SUM(amount_cents / (id + 1)) FROM orders GROUP BY status".to_string(), 2),
        ("aggregate_filtered_index", "SELECT SUM(amount_cents) FILTER (WHERE status = 'open' AND amount_cents >= 59960) FROM covered_orders".to_string(), 1),
        ("aggregate_filtered_index_grouped", "SELECT id, SUM(amount_cents) FILTER (WHERE status = 'open' AND amount_cents >= 59960) FROM covered_orders GROUP BY id".to_string(), 6000),
        ("aggregate_grouped_ranges", "SELECT status, SUM(amount_cents), AVG(amount_cents) FROM orders WHERE id IN (0, 100, 200, 300, 400, 500, 600, 700) GROUP BY status".to_string(), 1),
        // Several Reduce jobs over the same rows, and one job over 257 point ranges.
        ("aggregate_filtered_jobs", "SELECT SUM(amount_cents) FILTER (WHERE id < 2000), SUM(amount_cents) FILTER (WHERE id >= 2000 AND id < 4000), SUM(amount_cents) FILTER (WHERE id >= 4000) FROM orders".to_string(), 1),
        ("aggregate_seeded_jobs", "SELECT status, SUM(CASE WHEN id < 3000 THEN amount_cents * 2 END), SUM(CASE WHEN id >= 3000 THEN amount_cents * 2 END) FROM orders GROUP BY status".to_string(), 2),
        ("aggregate_points_257", format!("SELECT SUM(amount_cents) FROM orders WHERE id IN ({points})"), 1),
        // Range predicates on Z-order index fields. `zorder_points` has x = i % 128 and
        // y = i / 128, and `zorder_flags` straddles zero in x and has flag = i % 7 != 0.
        ("zorder_range_aggregate", "SELECT COUNT(*), SUM(value) FROM zorder_points WHERE x >= 16 AND x < 112 AND y >= 8 AND y < 56".to_string(), 1),
        ("zorder_covering_ids", "SELECT id FROM zorder_points WHERE x >= 16 AND x < 112 AND y >= 8 AND y < 56".to_string(), 4608),
        ("zorder_covering_xy_id", "SELECT x, y, id FROM zorder_points WHERE x >= 16 AND x < 112 AND y >= 8 AND y < 56".to_string(), 4608),
        ("zorder_covering_bool", "SELECT id FROM zorder_flags WHERE x >= -3072 AND x < 3072 AND flag = true".to_string(), 5267),
        ("aggregate_sparse", format!("SELECT id, {} FROM orders GROUP BY id", (0..8).map(|i| format!("SUM(amount_cents) FILTER (WHERE amount_cents >= {})", i * 1000)).collect::<Vec<_>>().join(", ")), 6000),
    ];
    // Profiles include client and in-process server allocations on one runtime thread
    for (name, sql, expected_rows) in &cases {
        let plan = fixture.plan(sql);
        if name.starts_with("zorder_") {
            let text = displayable(plan.as_ref()).indent(true).to_string();
            assert!(
                text.contains("secondary_index(z_idx, z_order)"),
                "{name} skips the Z-order index:\n{text}"
            );
            check_zorder_results(name, &fixture.collect(plan));
        } else {
            assert_eq!(fixture.execute(plan), *expected_rows, "{name}");
        }
        fixture.traffic.start_profile();
        let plan = fixture.plan(sql);
        fixture.traffic.profile(name, "planning");
        fixture.traffic.start_profile();
        assert_eq!(fixture.execute(plan.clone()), *expected_rows, "{name}");
        fixture.traffic.profile(name, "execution");
        if *name == "lookup_suffix_topk" {
            let traffic = &fixture.traffic;
            assert_eq!(traffic.range.load(Ordering::Relaxed), 1, "{name}");
            assert_eq!(traffic.lookup_keys.load(Ordering::Relaxed), 10, "{name}");
        }
        if name.starts_with("zorder_") {
            let traffic = &fixture.traffic;
            let aggregate = *name == "zorder_range_aggregate";
            assert_eq!(
                traffic.reduce.load(Ordering::Relaxed),
                u64::from(aggregate),
                "{name}"
            );
            assert_eq!(
                traffic.range.load(Ordering::Relaxed),
                u64::from(!aggregate),
                "{name}"
            );
            assert_eq!(traffic.lookup_keys.load(Ordering::Relaxed), 0, "{name}");
            if !aggregate {
                assert!(
                    traffic.backend_rows.load(Ordering::Relaxed) > *expected_rows as u64,
                    "{name} must recheck false positives"
                );
            }
        }
        c.bench_with_input(
            BenchmarkId::new("exoware_sql_planning", name),
            sql,
            |b, sql| {
                b.iter(|| std::hint::black_box(fixture.plan(sql)));
            },
        );
        c.bench_with_input(
            BenchmarkId::new("exoware_sql_execution", name),
            &plan,
            |b, plan| {
                b.iter(|| assert_eq!(fixture.execute(plan.clone()), *expected_rows));
            },
        );
    }
    // Pushed aggregates again on a multi-thread runtime, where the Store's reductions use
    // several cores. The single-thread numbers above count per-request work only.
    let multi_thread = Fixture::multi_thread();
    for (name, sql, expected_rows) in cases.iter().filter(|(name, _, _)| {
        [
            "aggregate_fused",
            "aggregate_scalar",
            "aggregate_grouped",
            "aggregate_float_ranges",
            "aggregate_grouped_ranges",
            "aggregate_filtered_jobs",
            "aggregate_seeded_jobs",
            "aggregate_points_257",
        ]
        .contains(name)
    }) {
        let plan = multi_thread.plan(sql);
        assert_eq!(multi_thread.execute(plan.clone()), *expected_rows, "{name}");
        c.bench_with_input(
            BenchmarkId::new("exoware_sql_execution_mt", name),
            &plan,
            |b, plan| {
                b.iter(|| assert_eq!(multi_thread.execute(plan.clone()), *expected_rows));
            },
        );
    }
    drop(multi_thread);
    c.bench_function("exoware_sql_end_to_end_index_scan", |b| {
        b.iter(|| assert_eq!(fixture.execute(fixture.plan(&cases[0].1)), 1000));
    });
    for (name, sql, expected_rows) in [
        ("scalar", "SELECT 1", 1),
        (
            "single_row",
            "SELECT id, amount_cents, payload FROM orders WHERE id = 42",
            1,
        ),
        (
            "large_result",
            "SELECT id, amount_cents, payload FROM orders",
            6000,
        ),
    ] {
        assert_eq!(fixture.execute(fixture.plan(sql)), expected_rows, "{name}");
        fixture.query_rpc(sql);
        fixture.traffic.start_profile();
        fixture.query_rpc(sql);
        fixture.traffic.profile(name, "sql_rpc");
        c.bench_with_input(BenchmarkId::new("exoware_sql_rpc", name), &sql, |b, sql| {
            b.iter(|| fixture.query_rpc(sql));
        });
    }
}

criterion_group!(benches, read_path_perf);
criterion_main!(benches);
