#[path = "../../qmdb/rs/tests/common/operations.rs"]
mod qmdb;

use axum::{
    routing::get,
    serve::{Listener, ListenerExt},
    Router,
};
use bytes::Bytes;
use commonware_cryptography::Sha256;
use commonware_storage::{
    merkle::{mmr, Location},
    qmdb::{keyless::variable::Operation as KeylessOperation, value::VariableEncoding},
};
use connectrpc::client::ClientConfig;
use datafusion::arrow::{array::Int64Array, datatypes::DataType, ipc::reader::StreamReader};
use exoware_qmdb::{
    adapter::upload::{stage_authenticated_range, stage_watermark},
    service::{
        client::rpc::{OperationLogClient, VerifiedSubscribeFrame},
        proto::qmdb::v1::SubscribeRequest as QmdbSubscribeRequest,
    },
    QmdbError,
};
use exoware_sdk::{
    keys::Key,
    kv_codec::Utf8,
    proto::PreferZstdHttpClient,
    prune_policy::{GroupBy, KeysScope, OrderBy, OrderEncoding, PrunePolicy, RetainPolicy},
    selector::Selector,
    stream_filter::StreamFilter,
    transport::set_tcp_nodelay,
    PrefixedStoreClient, RetryConfig, StoreBatch, StoreClient, StoreKeyPrefix, StoreWriteBatch,
    StoreWriteBatchUpload, StreamSubscription,
};
use exoware_sql::{
    proto::sql::v1::{ServiceClient as SqlServiceClient, SubscribeRequest as SqlSubscribeRequest},
    sql_stack, CellValue, KvSchema, SqlServer, TableColumnConfig,
};
use futures::stream::{FuturesUnordered, StreamExt};
use std::{num::NonZeroUsize, sync::Arc, time::Duration};

type Digest = commonware_cryptography::sha256::Digest;
type QmdbFamily = mmr::Family;
type QmdbLocation = Location<QmdbFamily>;
type QmdbOperation = KeylessOperation<QmdbFamily, Vec<u8>>;
type QmdbReader = exoware_qmdb::adapter::Keyless<QmdbFamily, Sha256, Vec<u8>>;
type QmdbConnectClient =
    OperationLogClient<PreferZstdHttpClient, QmdbFamily, Sha256, QmdbOperation>;

/// Spawns a local simulator and returns a client for it.
async fn local_store_client() -> StoreClient {
    local_store_client_with_store().await.0
}

/// Spawns a local simulator and returns a client for it and the store behind it.
async fn local_store_client_with_store() -> (StoreClient, exoware_simulator::RocksStore) {
    let (_task, url, store) = exoware_simulator::open_temp_with_store()
        .await
        .expect("spawn simulator");
    let client = StoreClient::builder()
        .url(&url)
        .retry_config(RetryConfig::disabled())
        .build()
        .expect("build store client");
    (client, store)
}

async fn health() -> &'static str {
    "ok"
}

async fn wait_for_health(base: &str) {
    let url = format!("{base}/health");
    let client = reqwest::Client::new();
    for _ in 0..200 {
        if client
            .get(&url)
            .send()
            .await
            .ok()
            .is_some_and(|response| response.status().is_success())
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("server did not become ready at {url}");
}

async fn spawn_sql_service(schema: KvSchema) -> (tokio::task::JoinHandle<()>, String) {
    let server = Arc::new(SqlServer::new(schema).expect("sql server"));
    let app = Router::new()
        .route("/health", get(health))
        .fallback_service(sql_stack(server));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind sql service")
        .tap_io(set_tcp_nodelay);
    let port = listener.local_addr().expect("sql addr").port();
    let url = format!("http://127.0.0.1:{port}");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    wait_for_health(&url).await;
    (handle, url)
}

async fn spawn_qmdb_service(store: PrefixedStoreClient) -> (tokio::task::JoinHandle<()>, String) {
    let app = Router::new()
        .route("/health", get(health))
        .fallback_service(
            exoware_qmdb::service::server::keyless_operation_log_stack::<
                QmdbFamily,
                Sha256,
                Vec<u8>,
                VariableEncoding<Vec<u8>>,
            >(store, ((0..=10000).into(), ())),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind qmdb service")
        .tap_io(set_tcp_nodelay);
    let port = listener.local_addr().expect("qmdb addr").port();
    let url = format!("http://127.0.0.1:{port}");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    wait_for_health(&url).await;
    (handle, url)
}

fn sql_rpc_client(base: &str) -> SqlServiceClient<PreferZstdHttpClient> {
    SqlServiceClient::new(
        PreferZstdHttpClient::plaintext(),
        ClientConfig::new(base.parse().expect("sql uri")),
    )
}

fn qmdb_rpc_client(base: &str) -> QmdbConnectClient {
    QmdbConnectClient::plaintext(base, ((0..=10000).into(), ()))
}

fn store_prefix(prefix: u8) -> StoreKeyPrefix {
    StoreKeyPrefix::new(vec![prefix]).expect("valid integration prefix")
}

fn all_logical_keys_filter() -> StreamFilter {
    StreamFilter {
        selectors: vec![Selector {
            prefix: Bytes::new(),
            payload_regex: Utf8::from("(?s-u).*"),
        }],
        value_filters: vec![],
    }
}

async fn next_frame(sub: &mut StreamSubscription, timeout_ms: u64) -> Option<StoreBatch> {
    tokio::time::timeout(Duration::from_millis(timeout_ms), sub.next())
        .await
        .ok()
        .and_then(|result| result.expect("stream frame"))
}

fn keyless_reader(store: PrefixedStoreClient) -> QmdbReader {
    QmdbReader::new(store, ((0..=10000).into(), ()))
}

async fn commit_qmdb_upload(
    store: &PrefixedStoreClient,
    operations: &[QmdbOperation],
) -> Result<u64, QmdbError> {
    let (_, prepared) = qmdb::prepare_operations(operations, &((0..=10000).into(), ()));
    let latest = prepared.latest_location();
    let mut batch = StoreWriteBatch::new();
    stage_authenticated_range(store, prepared, &mut batch)?;
    stage_watermark(store, latest, &mut batch)?;
    Ok(batch.commit(store.client()).await?)
}

fn qmdb_operations(label: &str, batch: usize) -> Vec<QmdbOperation> {
    vec![
        QmdbOperation::Append(format!("{label}-append-{batch}-0").into_bytes()),
        QmdbOperation::Append(format!("{label}-append-{batch}-1").into_bytes()),
        QmdbOperation::Commit(
            Some(format!("{label}-commit-{batch}").into_bytes()),
            QmdbLocation::new(0),
        ),
    ]
}

async fn retry_qmdb<F, Fut, T>(f: F, label: &str) -> T
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = Result<T, QmdbError>>,
{
    for attempt in 1..=20 {
        match f().await {
            Ok(value) => return value,
            Err(err) if attempt < 20 => {
                eprintln!("{label}: attempt {attempt} failed: {err}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(err) => panic!("{label}: failed after {attempt} attempts: {err}"),
        }
    }
    unreachable!("retry loop always returns or panics")
}

async fn drive_qmdb_uploads(
    store: PrefixedStoreClient,
    batches: Vec<Vec<QmdbOperation>>,
) -> (Vec<QmdbOperation>, Vec<u64>, u64) {
    let mut expected = Vec::new();
    let mut in_flight = FuturesUnordered::new();
    for operations in batches {
        let start = QmdbLocation::new(expected.len() as u64);
        expected.extend(operations);
        let (_, prepared) =
            qmdb::prepare_operation_range(&expected, start, &((0..=10000).into(), ()));

        let mut data = StoreWriteBatch::new();
        stage_authenticated_range(&store, prepared, &mut data).expect("stage qmdb data");
        let store = store.clone();
        in_flight.push(async move { data.commit(store.client()).await });
    }
    let mut sequences = Vec::new();
    while let Some(result) = in_flight.next().await {
        sequences.push(result.expect("qmdb data upload"));
    }
    assert!(
        keyless_reader(store.clone())
            .latest_published_watermark()
            .await
            .unwrap()
            .is_none(),
        "persisted data must await the caller's publication barrier"
    );
    // The caller publishes only after every preceding data upload has persisted
    let mut publication = StoreWriteBatch::new();
    stage_watermark(
        &store,
        QmdbLocation::new(expected.len() as u64 - 1),
        &mut publication,
    )
    .expect("stage qmdb watermark");
    let published = publication
        .commit(store.client())
        .await
        .expect("publish qmdb watermark");
    (expected, sequences, published)
}

fn qmdb_operation_sort_key(op: &QmdbOperation) -> (u8, Option<&[u8]>, u64) {
    match op {
        QmdbOperation::Append(value) => (0, Some(value.as_slice()), 0),
        QmdbOperation::Commit(value, floor) => (1, value.as_deref(), **floor),
    }
}

fn sorted_qmdb_operations(mut ops: Vec<QmdbOperation>) -> Vec<QmdbOperation> {
    ops.sort_by(|left, right| qmdb_operation_sort_key(left).cmp(&qmdb_operation_sort_key(right)));
    ops
}

fn expected_qmdb_frame(ops: &[QmdbOperation]) -> Vec<(QmdbLocation, QmdbOperation)> {
    ops.iter()
        .enumerate()
        .map(|(idx, op)| (QmdbLocation::new(idx as u64), op.clone()))
        .collect()
}

fn collect_int64_column(
    batches: &[datafusion::arrow::record_batch::RecordBatch],
    index: usize,
) -> Vec<i64> {
    let mut out = Vec::new();
    for batch in batches {
        let col = batch
            .column(index)
            .as_any()
            .downcast_ref::<Int64Array>()
            .expect("int64 column");
        for row in 0..batch.num_rows() {
            out.push(col.value(row));
        }
    }
    out
}

#[tokio::test]
async fn test_prefixed_clients_support_atomic_batch_get_range_and_stream() {
    let base = local_store_client().await;
    let a = base.prefixed(store_prefix(1));
    let b = base.prefixed(store_prefix(2));
    let unprefixed = base.unprefixed();

    let mut sub_a = a
        .stream()
        .subscribe(all_logical_keys_filter(), None)
        .await
        .expect("subscribe a");
    let mut sub_b = b
        .stream()
        .subscribe(all_logical_keys_filter(), None)
        .await
        .expect("subscribe b");
    tokio::time::sleep(Duration::from_millis(50)).await;

    let shared = Bytes::from_static(b"shared-key");
    let only_a = Bytes::from_static(b"only-a");
    let mut batch = StoreWriteBatch::new();
    batch.push(&a, &shared, b"value-a").expect("push a shared");
    batch.push(&b, &shared, b"value-b").expect("push b shared");
    batch.push(&a, &only_a, b"value-a2").expect("push a only");
    let sequence = batch
        .commit(&base)
        .await
        .expect("commit cross-prefix batch");

    assert_eq!(
        a.query().get(&shared).await.expect("get a").as_deref(),
        Some(&b"value-a"[..])
    );
    assert_eq!(
        b.query().get(&shared).await.expect("get b").as_deref(),
        Some(&b"value-b"[..])
    );
    assert!(
        unprefixed
            .query()
            .get(&shared)
            .await
            .expect("base get")
            .is_none(),
        "unprefixed client must not see logical prefixed key"
    );

    let a_rows = a
        .query()
        .range(&Key::new(), &Key::new(), 10)
        .await
        .expect("range a");
    assert_eq!(a_rows.len(), 2);
    assert!(a_rows
        .iter()
        .any(|(key, value)| key == &shared && value.as_ref() == b"value-a"));
    assert!(a_rows
        .iter()
        .any(|(key, value)| key == &only_a && value.as_ref() == b"value-a2"));

    let stream_batch_a = a
        .stream()
        .get_batch(sequence)
        .await
        .expect("stream get a")
        .expect("batch a");
    assert_eq!(stream_batch_a.entries.len(), 2);
    assert_eq!(stream_batch_a.sequence_number, sequence);
    assert!(stream_batch_a
        .entries
        .iter()
        .all(|entry| entry.key == shared || entry.key == only_a));

    let frame_a = next_frame(&mut sub_a, 1_000).await.expect("stream frame a");
    let frame_b = next_frame(&mut sub_b, 1_000).await.expect("stream frame b");
    assert_eq!(frame_a.sequence_number, sequence);
    assert_eq!(frame_b.sequence_number, sequence);
    assert_eq!(frame_a.entries.len(), 2);
    assert_eq!(frame_b.entries.len(), 1);
    assert_eq!(frame_b.entries[0].key, shared);
    assert_eq!(frame_b.entries[0].value.as_ref(), b"value-b");
}

#[tokio::test]
async fn test_sql_schemas_are_isolated_by_store_prefix() {
    let base = local_store_client().await;
    let schema_a = make_sql_schema(base.prefixed(store_prefix(0)));
    let schema_b = make_sql_schema(base.prefixed(store_prefix(1)));

    let mut writer_a = schema_a.batch_writer();
    writer_a
        .insert("items", vec![CellValue::Int64(1), CellValue::Int64(100)])
        .expect("insert a1")
        .insert("items", vec![CellValue::Int64(2), CellValue::Int64(200)])
        .expect("insert a2");
    let mut writer_b = schema_b.batch_writer();
    writer_b
        .insert("items", vec![CellValue::Int64(1), CellValue::Int64(1000)])
        .expect("insert b1")
        .insert("items", vec![CellValue::Int64(3), CellValue::Int64(3000)])
        .expect("insert b3");

    let (seq_a, seq_b) = tokio::join!(writer_a.flush(), writer_b.flush());
    assert!(seq_a.expect("flush a").expect("rows pending") > 0);
    assert!(seq_b.expect("flush b").expect("rows pending") > 0);

    assert_eq!(
        query_sql_items(base.prefixed(store_prefix(0))).await,
        (vec![1, 2], vec![100, 200])
    );
    assert_eq!(
        query_sql_items(base.prefixed(store_prefix(1))).await,
        (vec![1, 3], vec![1000, 3000])
    );
}

#[tokio::test]
async fn test_sql_streaming_is_isolated_by_store_prefix() {
    let base = local_store_client().await;
    let store_a = base.prefixed(store_prefix(0));
    let store_b = base.prefixed(store_prefix(1));
    let (_sql_server_a, sql_url_a) = spawn_sql_service(make_sql_schema(store_a.clone())).await;
    let (_sql_server_b, sql_url_b) = spawn_sql_service(make_sql_schema(store_b.clone())).await;
    let sql_a = sql_rpc_client(&sql_url_a);
    let sql_b = sql_rpc_client(&sql_url_b);

    let mut sub_a = sql_a
        .subscribe(SqlSubscribeRequest {
            table: "items".to_string(),
            ..Default::default()
        })
        .await
        .expect("subscribe sql a");
    let mut sub_b = sql_b
        .subscribe(SqlSubscribeRequest {
            table: "items".to_string(),
            ..Default::default()
        })
        .await
        .expect("subscribe sql b");
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut writer_b = make_sql_schema(store_b.clone()).batch_writer();
    writer_b
        .insert("items", vec![CellValue::Int64(9), CellValue::Int64(900)])
        .expect("insert b stream");
    let seq_b = writer_b
        .flush()
        .await
        .expect("flush b stream")
        .expect("rows pending");
    assert!(seq_b > 0);

    assert!(
        tokio::time::timeout(Duration::from_millis(200), sub_a.message())
            .await
            .is_err(),
        "sql prefix A subscriber must not receive prefix B rows"
    );
    let frame_b = tokio::time::timeout(Duration::from_secs(2), sub_b.message())
        .await
        .expect("sql b timeout")
        .expect("sql b stream")
        .expect("sql b frame")
        .to_owned_message();
    assert_eq!(frame_b.sequence_number, seq_b);
    let batches_b = StreamReader::try_new(frame_b.results.as_ref(), None)
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(collect_int64_column(&batches_b, 0), vec![9]);
    assert_eq!(collect_int64_column(&batches_b, 1), vec![900]);

    let mut writer_a = make_sql_schema(store_a).batch_writer();
    writer_a
        .insert("items", vec![CellValue::Int64(4), CellValue::Int64(400)])
        .expect("insert a stream");
    let seq_a = writer_a
        .flush()
        .await
        .expect("flush a stream")
        .expect("rows pending");
    assert!(seq_a > 0);

    let frame_a = tokio::time::timeout(Duration::from_secs(2), sub_a.message())
        .await
        .expect("sql a timeout")
        .expect("sql a stream")
        .expect("sql a frame")
        .to_owned_message();
    assert_eq!(frame_a.sequence_number, seq_a);
    let batches_a = StreamReader::try_new(frame_a.results.as_ref(), None)
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(collect_int64_column(&batches_a, 0), vec![4]);
    assert_eq!(collect_int64_column(&batches_a, 1), vec![400]);
}

fn make_sql_schema(store: PrefixedStoreClient) -> KvSchema {
    KvSchema::new(store)
        .table(
            "items",
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("amount_cents", DataType::Int64, false),
            ],
            vec!["id".to_string()],
            vec![],
        )
        .expect("sql schema")
}

async fn query_sql_items(store: PrefixedStoreClient) -> (Vec<i64>, Vec<i64>) {
    let ctx = exoware_sql::SqlContext::new(store.clone());
    ctx.register_schema(make_sql_schema(store))
        .expect("register schema");
    let batches = ctx
        .sql("SELECT id, amount_cents FROM items ORDER BY id")
        .await
        .expect("sql")
        .collect()
        .await
        .expect("collect");
    (
        collect_int64_column(&batches, 0),
        collect_int64_column(&batches, 1),
    )
}

#[tokio::test]
async fn test_prefixed_qmdb_uploads_handle_concurrent_inflight_batches_per_instance() {
    let base = local_store_client().await;
    let store_a = base.prefixed(store_prefix(4));
    let store_b = base.prefixed(store_prefix(5));

    let batches_a: Vec<Vec<QmdbOperation>> = (0..8).map(|idx| qmdb_operations("a", idx)).collect();
    let batches_b: Vec<Vec<QmdbOperation>> = (0..8).map(|idx| qmdb_operations("b", idx)).collect();
    let total_a: usize = batches_a.iter().map(Vec::len).sum();
    let total_b: usize = batches_b.iter().map(Vec::len).sum();

    let ((expected_a, sequences_a, published_a), (expected_b, sequences_b, published_b)) = tokio::join!(
        drive_qmdb_uploads(store_a.clone(), batches_a),
        drive_qmdb_uploads(store_b.clone(), batches_b)
    );
    assert_eq!(sequences_a.len(), 8);
    assert_eq!(sequences_b.len(), 8);
    assert!(sequences_a.iter().all(|sequence| *sequence < published_a));
    assert!(sequences_b.iter().all(|sequence| *sequence < published_b));

    let latest_a = QmdbLocation::new((total_a - 1) as u64);
    let latest_b = QmdbLocation::new((total_b - 1) as u64);
    let reader_a = keyless_reader(store_a);
    let reader_b = keyless_reader(store_b);

    let proof_a = retry_qmdb(
        || {
            let reader = reader_a.clone();
            async move {
                reader
                    .operation_range(
                        latest_a,
                        QmdbLocation::new(0),
                        std::num::NonZeroU32::new(total_a as u32).unwrap(),
                        None,
                    )
                    .await
            }
        },
        "reader a proof",
    )
    .await;
    let proof_b = retry_qmdb(
        || {
            let reader = reader_b.clone();
            async move {
                reader
                    .operation_range(
                        latest_b,
                        QmdbLocation::new(0),
                        std::num::NonZeroU32::new(total_b as u32).unwrap(),
                        None,
                    )
                    .await
            }
        },
        "reader b proof",
    )
    .await;

    let root_a = retry_qmdb(
        || {
            let reader = reader_a.clone();
            async move { reader.root_at(latest_a, None).await }
        },
        "reader a root",
    )
    .await;
    let root_b = retry_qmdb(
        || {
            let reader = reader_b.clone();
            async move { reader.root_at(latest_b, None).await }
        },
        "reader b root",
    )
    .await;

    assert_eq!(proof_a.root, root_a);
    assert_eq!(proof_b.root, root_b);
    assert_eq!(
        root_a,
        qmdb::prepare_operations(&expected_a, &((0..=10000).into(), ())).0
    );
    assert_eq!(
        root_b,
        qmdb::prepare_operations(&expected_b, &((0..=10000).into(), ())).0
    );
    assert_eq!(
        sorted_qmdb_operations(proof_a.operations),
        sorted_qmdb_operations(expected_a)
    );
    assert_eq!(
        sorted_qmdb_operations(proof_b.operations),
        sorted_qmdb_operations(expected_b)
    );
    assert_ne!(root_a, root_b, "instances wrote different operations");
}

#[tokio::test]
async fn test_prepared_sql_and_qmdb_batches_commit_atomically_with_sequence_receipts() {
    let base = local_store_client().await;
    let sql_store = base.prefixed(store_prefix(0));
    let qmdb_store = base.prefixed(store_prefix(4));
    let mut sql_writer = make_sql_schema(sql_store.clone()).batch_writer();
    sql_writer
        .insert("items", vec![CellValue::Int64(42), CellValue::Int64(4200)])
        .expect("insert atomic sql");

    let ops1 = qmdb_operations("atomic", 0);
    let ops2 = qmdb_operations("atomic", 1);
    let expected_qmdb: Vec<QmdbOperation> = ops1.iter().chain(&ops2).cloned().collect();
    let (_, prepared_qmdb_1) = qmdb::prepare_operations(&ops1, &((0..=10000).into(), ()));
    let (expected_root, prepared_qmdb_2) = qmdb::prepare_operation_range(
        &expected_qmdb,
        QmdbLocation::new(ops1.len() as u64),
        &((0..=10000).into(), ()),
    );
    let mut prepared_sql = sql_writer
        .prepare_upload()
        .expect("prepare sql")
        .expect("sql rows");

    assert_eq!(
        query_sql_items(sql_store.clone()).await,
        (vec![], vec![]),
        "prepared SQL rows must not be visible before the Store batch commits"
    );
    assert!(
        keyless_reader(qmdb_store.clone())
            .latest_published_watermark()
            .await
            .expect("pre-commit watermark")
            .is_none(),
        "prepared QMDB rows must not publish a watermark before commit"
    );

    let mut batch = StoreWriteBatch::new();
    StoreWriteBatchUpload::stage_upload(&sql_writer, &mut prepared_sql, &mut batch)
        .expect("stage sql");
    stage_authenticated_range(&qmdb_store, prepared_qmdb_1, &mut batch).expect("stage qmdb 1");
    stage_authenticated_range(&qmdb_store, prepared_qmdb_2, &mut batch).expect("stage qmdb 2");
    stage_watermark(&qmdb_store, QmdbLocation::new(5), &mut batch).expect("stage qmdb watermark");

    let sequence = batch.commit(&base).await.expect("atomic Store commit");
    let sql_receipt =
        StoreWriteBatchUpload::mark_upload_persisted(&sql_writer, prepared_sql, sequence).await;
    assert_eq!(sql_receipt.request_id, 0);
    assert_eq!(sql_receipt.store_sequence_number, sequence);
    assert_eq!(
        keyless_reader(qmdb_store.clone())
            .latest_published_watermark()
            .await
            .unwrap(),
        Some(QmdbLocation::new(5))
    );
    let qmdb_stream_batch = qmdb_store
        .stream()
        .get_batch(sequence)
        .await
        .expect("atomic qmdb stream")
        .expect("QMDB rows must share the SQL Store sequence");
    assert_eq!(qmdb_stream_batch.sequence_number, sequence);

    assert_eq!(query_sql_items(sql_store).await, (vec![42], vec![4200]));
    let reader = keyless_reader(qmdb_store);
    let proof = retry_qmdb(
        || {
            let reader = reader.clone();
            let expected_len = expected_qmdb.len() as u32;
            async move {
                reader
                    .operation_range(
                        QmdbLocation::new(5),
                        QmdbLocation::new(0),
                        std::num::NonZeroU32::new(expected_len).unwrap(),
                        None,
                    )
                    .await
            }
        },
        "atomic qmdb proof",
    )
    .await;
    assert_eq!(proof.operations, expected_qmdb);
    assert_eq!(proof.root, expected_root);
}

#[tokio::test]
async fn test_qmdb_streaming_is_isolated_by_store_prefix() {
    let base = local_store_client().await;
    let store_a = base.prefixed(store_prefix(4));
    let store_b = base.prefixed(store_prefix(5));
    let (_qmdb_server_a, qmdb_url_a) = spawn_qmdb_service(store_a.clone()).await;
    let (_qmdb_server_b, qmdb_url_b) = spawn_qmdb_service(store_b.clone()).await;
    let qmdb_a = qmdb_rpc_client(&qmdb_url_a);
    let qmdb_b = qmdb_rpc_client(&qmdb_url_b);

    let mut sub_a = qmdb_a
        .subscribe(QmdbSubscribeRequest::default())
        .await
        .expect("subscribe qmdb a");
    let mut sub_b = qmdb_b
        .subscribe(QmdbSubscribeRequest::default())
        .await
        .expect("subscribe qmdb b");
    tokio::time::sleep(Duration::from_millis(50)).await;

    let ops_b = qmdb_operations("stream-b", 0);
    commit_qmdb_upload(&store_b, &ops_b)
        .await
        .expect("upload b stream");
    let root_b = keyless_reader(store_b.clone())
        .root_at(QmdbLocation::new((ops_b.len() - 1) as u64), None)
        .await
        .expect("root b");

    assert!(
        tokio::time::timeout(
            Duration::from_millis(200),
            sub_a.message_with_root(|_| {
                Err(QmdbError::CorruptData(
                    "prefix A unexpectedly received prefix B proof".to_string(),
                ))
            })
        )
        .await
        .is_err(),
        "qmdb prefix A subscriber must not receive prefix B operations"
    );
    let frame_b: VerifiedSubscribeFrame<Digest, QmdbOperation, QmdbFamily> = tokio::time::timeout(
        Duration::from_secs(5),
        sub_b.message_with_root(|_| Ok(root_b)),
    )
    .await
    .expect("qmdb b timeout")
    .expect("qmdb b stream")
    .expect("qmdb b frame");
    assert!(frame_b.resume_sequence_number > 0);
    assert_eq!(frame_b.operations, expected_qmdb_frame(&ops_b));

    let ops_a = qmdb_operations("stream-a", 0);
    commit_qmdb_upload(&store_a, &ops_a)
        .await
        .expect("upload a stream");
    let root_a = keyless_reader(store_a.clone())
        .root_at(QmdbLocation::new((ops_a.len() - 1) as u64), None)
        .await
        .expect("root a");

    let frame_a: VerifiedSubscribeFrame<Digest, QmdbOperation, QmdbFamily> = tokio::time::timeout(
        Duration::from_secs(5),
        sub_a.message_with_root(|_| Ok(root_a)),
    )
    .await
    .expect("qmdb a timeout")
    .expect("qmdb a stream")
    .expect("qmdb a frame");
    assert!(frame_a.resume_sequence_number > 0);
    assert_eq!(frame_a.operations, expected_qmdb_frame(&ops_a));
    assert_ne!(frame_a.root, frame_b.root);
}

#[tokio::test]
async fn test_prefixed_prune_composes_selector_and_prunes_cleanly() {
    // Regression test for prefix composition

    // The SDK prepends the store prefix to the logical selector's prefix
    // (prefix_prune_policies). The simulator compiles the policy with that MERGED
    // prefix and strips it from each key before the payload regex runs.
    let (base, engine) = local_store_client_with_store().await;
    let store = base.prefixed(StoreKeyPrefix::new(vec![0x05, 0x06]).unwrap());

    // LOGICAL keys carry the logical family prefix 0x07 and the versioned-payload
    // layout used by prune_contract.rs. These are the LOGICAL keys handed to the
    // prefixed client; the client prepends the [0x05, 0x06] store prefix itself,
    // so physical keys become [0x05, 0x06, 0x07, ...].
    let logical_key = |name: &[u8], version: u64| -> Key {
        let mut key = Vec::new();
        key.push(0x07);
        key.extend_from_slice(name);
        key.extend_from_slice(&[0x00, 0x00]);
        key.extend_from_slice(&version.to_be_bytes());
        Bytes::from(key)
    };

    let row_v1 = logical_key(b"row", 1);
    let row_v2 = logical_key(b"row", 2);
    let row_v3 = logical_key(b"row", 3);
    let alt_v7 = logical_key(b"alt", 7);
    let alt_v8 = logical_key(b"alt", 8);

    let mut batch = StoreWriteBatch::new();
    for (key, value) in [
        (&row_v1, b"row-v1".as_slice()),
        (&row_v2, b"row-v2".as_slice()),
        (&row_v3, b"row-v3".as_slice()),
        (&alt_v7, b"alt-v7".as_slice()),
        (&alt_v8, b"alt-v8".as_slice()),
    ] {
        batch.push(&store, key, value).expect("push versioned key");
    }
    batch.commit(&base).await.expect("commit versioned keys");

    // The LOGICAL prune policy's selector.prefix is the logical family [0x07],
    // NOT the composed bytes. Scope/group_by/order_by/retain mirror
    // prune_contract.rs's version_policy_with_encoding.
    let policy = PrunePolicy {
        scope: KeysScope {
            selector: Selector {
                prefix: Bytes::from(vec![0x07]),
                payload_regex: Utf8::from(
                    "(?s-u)^(?P<logical>(?:\\x00\\xFF|[^\\x00])*)\\x00\\x00(?P<version>.{8})$",
                ),
            },
            group_by: GroupBy {
                capture_groups: vec![Utf8::from("logical")],
            },
            order_by: Some(OrderBy {
                capture_group: Utf8::from("version"),
                encoding: OrderEncoding::U64Be,
            }),
        },
        retain: RetainPolicy::KeepLatest {
            count: NonZeroUsize::MIN,
        },
    };

    // The prefixed client turns the [0x07] logical selector into the merged
    // physical prefix [0x05, 0x06, 0x07] before it sends the policy.
    store.prune().prune(&[policy]).await.expect("prune");

    // A prune reply does not promise that the rows its policies remove are gone, so compact the
    // state before reading.
    tokio::task::spawn_blocking(move || engine.compact_state())
        .await
        .expect("compact state");

    // Verified through the prefixed client (which strips the store prefix
    // transparently). A wrong merged prefix leaves the policy matching no key,
    // and a stray byte at the end of the payload stops the payload regex from
    // matching, so either way the wrong rows would survive. Exact `KeepLatest`
    // results show that the merged prefix and the payload regex work through
    // the composed path.
    assert!(store
        .query()
        .get(&row_v1)
        .await
        .expect("get row v1")
        .is_none());
    assert!(store
        .query()
        .get(&row_v2)
        .await
        .expect("get row v2")
        .is_none());
    assert!(store
        .query()
        .get(&alt_v7)
        .await
        .expect("get alt v7")
        .is_none());
    assert_eq!(
        store
            .query()
            .get(&row_v3)
            .await
            .expect("get row v3")
            .as_deref(),
        Some(b"row-v3".as_slice())
    );
    assert_eq!(
        store
            .query()
            .get(&alt_v8)
            .await
            .expect("get alt v8")
            .as_deref(),
        Some(b"alt-v8".as_slice())
    );
}
