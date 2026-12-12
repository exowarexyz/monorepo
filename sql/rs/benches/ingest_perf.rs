//! Cost of encoding rows into store entries, for an `events` table with a composite primary key
//! and covered secondary indexes. The table has 12 columns, or 48 in the `48_columns` case,
//! which adds 36 integer columns.
//!
//! `batch_writer_insert*` passes rows as cell values to `BatchWriter::insert` and never touches
//! the network. The plain case has two indexes (3 entries per row), the others four (5 entries
//! per row). `sql_insert` runs `INSERT INTO events SELECT * FROM src` from an in-memory table,
//! so it also reads the cells out of arrow batches, and then sends the entries over loopback to an
//! in-process store that decodes and discards them. `index_backfill_4_indexes` builds four
//! indexes over rows already in an in-process store: it reads the rows over loopback and sends
//! the index entries back, where they are decoded and dropped. Before measuring, each case prints
//! one `INGEST_PROFILE` line with the allocation calls and bytes of a single run.

use axum::{serve::ListenerExt, Router};
use bytes::Bytes;
use criterion::{criterion_group, criterion_main, BatchSize, Criterion};
use datafusion::{
    arrow::{
        array::{
            ArrayRef, BinaryArray, BooleanArray, Date32Array, Decimal128Array, Float64Array,
            Int64Array, RecordBatch, StringArray, TimestampMicrosecondArray, UInt64Array,
        },
        datatypes::{DataType, Field, Schema, TimeUnit},
    },
    datasource::MemTable,
};
use exoware_sdk::{transport::set_tcp_nodelay, StoreClient};
use exoware_server::{
    AtSequence, Batch, BatchCursor, BatchRequest, Ingest, IngestState, PutError, PutInput, Query,
    QueryExtra, QueryResult, QueryState, RangeRow, RangeSpec, Sequence,
};
use exoware_sql::{CellValue, IndexSpec, KvSchema, SqlContext, TableColumnConfig};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    collections::BTreeMap,
    ops::Bound::{Included, Unbounded},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
};

const ROWS: usize = 100_000;
const BATCH_ROWS: usize = 8192;

static ALLOC_CALLS: AtomicU64 = AtomicU64::new(0);
static ALLOC_BYTES: AtomicU64 = AtomicU64::new(0);

struct CountingAllocator;

#[global_allocator]
static GLOBAL_ALLOCATOR: CountingAllocator = CountingAllocator;

// SAFETY: Every method passes its arguments unchanged to `System`, which upholds the
// `GlobalAlloc` contract. The bookkeeping only updates atomics and never allocates.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        // SAFETY: The caller's guarantees for `layout` pass straight through.
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        // SAFETY: The caller's guarantees for `layout` pass straight through.
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: The caller's guarantees for `ptr` and `layout` pass straight through.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(new_size as u64, Ordering::Relaxed);
        // SAFETY: The caller's guarantees for `ptr`, `layout` and `new_size` pass straight through.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

fn profile(case: &str, run: impl FnOnce()) {
    ALLOC_CALLS.store(0, Ordering::Relaxed);
    ALLOC_BYTES.store(0, Ordering::Relaxed);
    run();
    println!(
        "INGEST_PROFILE {}",
        serde_json::json!({
            "case": case,
            "rows": ROWS,
            "allocation_calls": ALLOC_CALLS.load(Ordering::Relaxed),
            "allocation_bytes": ALLOC_BYTES.load(Ordering::Relaxed),
        })
    );
}

/// Drains every Put and keeps nothing.
#[derive(Default)]
struct Discard(AtomicU64);

impl Ingest for Discard {
    async fn put(&self, input: &mut PutInput) -> Result<u64, PutError> {
        while input
            .next_batch(exoware_server::ingest::DecodeBuffers::default())
            .await?
            .is_some()
        {}
        input.finish().await?;
        Ok(self.0.fetch_add(1, Ordering::Relaxed) + 1)
    }
}

/// Keeps the entries of every Put while `keep` is set. Otherwise it decodes them and drops
/// them. Serves range scans over what it kept.
#[derive(Default)]
struct MemStore {
    kv: Mutex<BTreeMap<Bytes, Bytes>>,
    keep: AtomicBool,
    sequence: AtomicU64,
}

impl Sequence for MemStore {
    fn current_sequence(&self) -> u64 {
        self.sequence.load(Ordering::Relaxed)
    }
}

impl Ingest for MemStore {
    async fn put(&self, input: &mut PutInput) -> Result<u64, PutError> {
        let keep = self.keep.load(Ordering::Relaxed);
        let mut kvs = Vec::new();
        while let Some(chunk) = input
            .next_batch(exoware_server::ingest::DecodeBuffers::default())
            .await?
        {
            if keep {
                kvs.extend(chunk.entries().map(|(key, value)| {
                    (Bytes::copy_from_slice(key), Bytes::copy_from_slice(value))
                }));
            }
        }
        input.finish().await?;
        self.kv.lock().unwrap().extend(kvs);
        let sequence = self.sequence.fetch_add(1, Ordering::Relaxed) + 1;
        if let Some(notifier) = input.notifier() {
            notifier.advance(sequence);
        }
        Ok(sequence)
    }
}

struct MemScan(std::vec::IntoIter<(Bytes, Bytes)>);

impl BatchCursor for MemScan {
    type Item = RangeRow;
    async fn next_batch(mut self, request: BatchRequest) -> Result<Batch<Self>, String> {
        let max_items = request.max_items;
        let items: Vec<_> = self.0.by_ref().take(max_items.get()).collect();
        Ok(Batch {
            items,
            next: (self.0.len() != 0).then_some(self),
            extra: QueryExtra::new(),
        })
    }
}

/// Copies the rows of one range out of `kv`, with `Query::range`'s bounds,
/// limit and direction.
fn scan_rows(
    kv: &BTreeMap<Bytes, Bytes>,
    start: &Bytes,
    end: &Bytes,
    limit: usize,
    forward: bool,
) -> MemScan {
    let end = if end.is_empty() {
        Unbounded
    } else {
        Included(end)
    };
    let range = kv.range::<Bytes, _>((Included(start), end));
    let clone = |(key, value): (&Bytes, &Bytes)| (key.clone(), value.clone());
    let rows: Vec<_> = if forward {
        range.take(limit).map(clone).collect()
    } else {
        range.rev().take(limit).map(clone).collect()
    };
    MemScan(rows.into_iter())
}

impl Query for MemStore {
    type RangeCursor = MemScan;
    type LookupCursor = exoware_server::VecLookupCursor;
    async fn get(&self, key: Bytes) -> Result<QueryResult<Option<Bytes>>, String> {
        Ok(QueryResult {
            value: self.kv.lock().unwrap().get(&key).cloned(),
            sequence_number: self.current_sequence(),
            extra: QueryExtra::new(),
        })
    }
    async fn get_many(
        &self,
        keys: Vec<Bytes>,
    ) -> Result<exoware_server::AtSequence<Self::LookupCursor>, String> {
        let kv = self.kv.lock().unwrap();
        let entries = keys
            .into_iter()
            .map(|key| {
                let value = kv.get(&key).cloned();
                (key, value)
            })
            .collect();
        Ok(exoware_server::AtSequence {
            value: exoware_server::VecLookupCursor::new(entries, QueryExtra::new()),
            sequence_number: self.current_sequence(),
        })
    }
    async fn range(&self, spec: RangeSpec) -> Result<AtSequence<MemScan>, String> {
        let RangeSpec {
            start,
            end,
            limit,
            mode,
        } = spec;
        let forward = mode == exoware_server::RangeMode::Forward;
        let kv = self.kv.lock().unwrap();
        Ok(AtSequence {
            value: scan_rows(&kv, &start, &end, limit, forward),
            sequence_number: self.current_sequence(),
        })
    }
    async fn range_many(&self, ranges: Vec<RangeSpec>) -> Result<AtSequence<Vec<MemScan>>, String> {
        let kv = self.kv.lock().unwrap();
        Ok(AtSequence {
            value: ranges
                .iter()
                .map(|r| {
                    scan_rows(
                        &kv,
                        &r.start,
                        &r.end,
                        r.limit,
                        r.mode == exoware_server::RangeMode::Forward,
                    )
                })
                .collect(),
            sequence_number: self.current_sequence(),
        })
    }
}

/// Table width and index count for one case.
#[derive(Clone, Copy)]
struct Shape {
    /// Integer columns appended after the 12 standard ones.
    extra_columns: usize,
    /// How many of the indexes from `indexes` the table has.
    indexes: usize,
}

const STANDARD: Shape = Shape {
    extra_columns: 0,
    indexes: 2,
};

fn columns(extra: usize) -> Vec<TableColumnConfig> {
    let mut columns = vec![
        TableColumnConfig::new("tenant", DataType::Utf8, false),
        TableColumnConfig::new("id", DataType::UInt64, false),
        TableColumnConfig::new("status", DataType::Utf8, false),
        TableColumnConfig::new("kind", DataType::Utf8, false),
        TableColumnConfig::new("amount", DataType::Float64, false),
        TableColumnConfig::new("qty", DataType::Int64, false),
        TableColumnConfig::new("flag", DataType::Boolean, false),
        TableColumnConfig::new("day", DataType::Date32, false),
        TableColumnConfig::new(
            "ts",
            DataType::Timestamp(TimeUnit::Microsecond, None),
            false,
        ),
        TableColumnConfig::new("price", DataType::Decimal128(18, 2), false),
        TableColumnConfig::new("note", DataType::Utf8, true),
        TableColumnConfig::new("payload", DataType::Binary, false),
    ];
    columns.extend(
        (0..extra).map(|j| TableColumnConfig::new(format!("extra_{j:02}"), DataType::Int64, false)),
    );
    columns
}

/// The first `count` of four covered indexes.
fn indexes(count: usize) -> Vec<IndexSpec> {
    let covered = |name: &str, key: [&str; 2], cover: &[&str]| {
        IndexSpec::lexicographic(name, key.map(String::from).to_vec())
            .unwrap()
            .with_cover_columns(cover.iter().map(|col| col.to_string()).collect())
    };
    let all = [
        covered("status_ts", ["status", "ts"], &["amount"]),
        covered("kind_day", ["kind", "day"], &["note"]),
        covered("day_qty", ["day", "qty"], &["payload"]),
        covered("flag_ts", ["flag", "ts"], &["price", "note"]),
    ];
    all.into_iter().take(count).collect()
}

fn schema(client: StoreClient, shape: Shape) -> KvSchema {
    KvSchema::new(client.unprefixed())
        .table(
            "events",
            columns(shape.extra_columns),
            vec!["tenant".into(), "id".into()],
            indexes(shape.indexes),
        )
        .unwrap()
}

const STATUSES: [&str; 4] = ["open", "pending", "shipped", "cancelled"];
const KINDS: [&str; 3] = ["purchase", "refund", "adjustment"];

fn cells(i: usize, extra: usize) -> Vec<CellValue> {
    let mut cells = vec![
        CellValue::Utf8(format!("tenant-{:03}", i % 97)),
        CellValue::UInt64(i as u64),
        CellValue::Utf8(STATUSES[i % 4].into()),
        CellValue::Utf8(KINDS[i % 3].into()),
        CellValue::Float64(i as f64 * 0.25),
        CellValue::Int64(i as i64 % 1000 - 500),
        CellValue::Boolean(i.is_multiple_of(2)),
        CellValue::Date32(19_000 + (i % 365) as i32),
        CellValue::Timestamp(1_700_000_000_000_000 + i as i64 * 1000),
        CellValue::Decimal128(i as i128 * 100 + 99),
        if i.is_multiple_of(5) {
            CellValue::Null
        } else {
            CellValue::Utf8(format!("note for row {i}"))
        },
        CellValue::Binary(vec![(i % 251) as u8; 32]),
    ];
    cells.extend((0..extra).map(|j| CellValue::Int64((i * (j + 1)) as i64)));
    cells
}

fn record_batches() -> (Arc<Schema>, Vec<RecordBatch>) {
    let schema = Arc::new(Schema::new(
        columns(0)
            .into_iter()
            .map(|col| Field::new(col.name, col.data_type, col.nullable))
            .collect::<Vec<_>>(),
    ));
    let batches = (0..ROWS)
        .step_by(BATCH_ROWS)
        .map(|start| {
            let rows = start..(start + BATCH_ROWS).min(ROWS);
            let arrays: Vec<ArrayRef> = vec![
                Arc::new(StringArray::from_iter_values(
                    rows.clone().map(|i| format!("tenant-{:03}", i % 97)),
                )),
                Arc::new(UInt64Array::from_iter_values(
                    rows.clone().map(|i| i as u64),
                )),
                Arc::new(StringArray::from_iter_values(
                    rows.clone().map(|i| STATUSES[i % 4]),
                )),
                Arc::new(StringArray::from_iter_values(
                    rows.clone().map(|i| KINDS[i % 3]),
                )),
                Arc::new(Float64Array::from_iter_values(
                    rows.clone().map(|i| i as f64 * 0.25),
                )),
                Arc::new(Int64Array::from_iter_values(
                    rows.clone().map(|i| i as i64 % 1000 - 500),
                )),
                Arc::new(BooleanArray::from_iter(
                    rows.clone().map(|i| Some(i.is_multiple_of(2))),
                )),
                Arc::new(Date32Array::from_iter_values(
                    rows.clone().map(|i| 19_000 + (i % 365) as i32),
                )),
                Arc::new(TimestampMicrosecondArray::from_iter_values(
                    rows.clone()
                        .map(|i| 1_700_000_000_000_000 + i as i64 * 1000),
                )),
                Arc::new(
                    Decimal128Array::from_iter_values(rows.clone().map(|i| i as i128 * 100 + 99))
                        .with_precision_and_scale(18, 2)
                        .unwrap(),
                ),
                Arc::new(StringArray::from_iter(rows.clone().map(|i| {
                    (!i.is_multiple_of(5)).then(|| format!("note for row {i}"))
                }))),
                Arc::new(BinaryArray::from_iter_values(
                    rows.map(|i| vec![(i % 251) as u8; 32]),
                )),
            ];
            RecordBatch::try_new(schema.clone(), arrays).unwrap()
        })
        .collect();
    (schema, batches)
}

fn insert_case(c: &mut Criterion, name: &str, shape: Shape) {
    let schema = schema(StoreClient::new("http://127.0.0.1:1"), shape);
    let rows = || {
        (0..ROWS)
            .map(|i| cells(i, shape.extra_columns))
            .collect::<Vec<_>>()
    };
    let insert_all = |rows: Vec<Vec<CellValue>>| {
        let mut writer = schema.batch_writer();
        for row in rows {
            writer.insert("events", row).unwrap();
        }
        assert_eq!(writer.pending_entry_count(), ROWS * (1 + shape.indexes));
        writer
    };
    let input = rows();
    profile(name, || drop(insert_all(input)));
    c.bench_function(name, |b| {
        b.iter_batched(rows, insert_all, BatchSize::PerIteration)
    });
}

fn batch_writer_insert(c: &mut Criterion) {
    insert_case(c, "batch_writer_insert", STANDARD);
    insert_case(
        c,
        "batch_writer_insert_4_indexes",
        Shape {
            extra_columns: 0,
            indexes: 4,
        },
    );
    insert_case(
        c,
        "batch_writer_insert_48_columns_4_indexes",
        Shape {
            extra_columns: 36,
            indexes: 4,
        },
    );
}

fn sql_insert(c: &mut Criterion) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let app = Router::new().route_service(
        "/log.ingest.v1.Service/Put",
        exoware_server::ingest_service(IngestState::new(Arc::new(Discard::default()))),
    );
    let listener = runtime
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = runtime.spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = StoreClient::builder()
        .url(&url)
        .client_transport(connectrpc::client::HttpClient::plaintext_http2_only())
        .build()
        .unwrap();
    let ctx = SqlContext::new(client.unprefixed());
    ctx.register_schema(schema(client, STANDARD)).unwrap();
    let (src_schema, batches) = record_batches();
    ctx.register_table(
        "src",
        Arc::new(MemTable::try_new(src_schema, vec![batches]).unwrap()),
    )
    .unwrap();
    let insert = || {
        runtime.block_on(async {
            let inserted = ctx
                .sql("INSERT INTO events SELECT * FROM src")
                .await
                .unwrap()
                .collect()
                .await
                .unwrap();
            assert_eq!(inserted.len(), 1);
        })
    };
    profile("sql_insert", insert);
    c.bench_function("sql_insert", |b| b.iter(insert));
    server.abort();
}

fn index_backfill(c: &mut Criterion) {
    const NAME: &str = "index_backfill_4_indexes";
    const SEED_ROWS_PER_FLUSH: usize = 10_000;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let store = Arc::new(MemStore::default());
    let app = Router::new()
        .route_service(
            "/log.ingest.v1.Service/Put",
            exoware_server::ingest_service(IngestState::new(store.clone())),
        )
        .fallback_service(exoware_server::query_service(QueryState::new(
            store.clone(),
        )));
    let listener = runtime
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let listener = listener.tap_io(set_tcp_nodelay);
    let server = runtime.spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = StoreClient::builder()
        .url(&url)
        .client_transport(connectrpc::client::HttpClient::plaintext_http2_only())
        .build()
        .unwrap();

    // Seed the base rows through a schema without indexes, then stop keeping writes so every
    // backfill run reads the same rows.
    let seed = schema(
        client.clone(),
        Shape {
            extra_columns: 0,
            indexes: 0,
        },
    );
    store.keep.store(true, Ordering::Relaxed);
    runtime.block_on(async {
        for start in (0..ROWS).step_by(SEED_ROWS_PER_FLUSH) {
            let mut writer = seed.batch_writer();
            for i in start..(start + SEED_ROWS_PER_FLUSH).min(ROWS) {
                writer.insert("events", cells(i, 0)).unwrap();
            }
            writer.flush().await.unwrap();
        }
    });
    store.keep.store(false, Ordering::Relaxed);

    let target = schema(
        client,
        Shape {
            extra_columns: 0,
            indexes: 4,
        },
    );
    let backfill = || {
        runtime.block_on(async {
            let report = target.backfill_added_indexes("events", &[]).await.unwrap();
            assert_eq!(report.scanned_rows, ROWS as u64);
            assert_eq!(report.index_entries_written, ROWS as u64 * 4);
        })
    };
    profile(NAME, backfill);
    c.bench_function(NAME, |b| b.iter(backfill));
    server.abort();
}

criterion_group! {
    name = benches;
    config = Criterion::default().sample_size(20);
    targets = batch_writer_insert, sql_insert, index_backfill
}
criterion_main!(benches);
