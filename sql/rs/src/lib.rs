//! SQL over an Exoware Store, built on DataFusion.
//!
//! Names starting with `Kv` belong to the Store-backed key-layout layer. [`KvSchema`]
//! declares tables and maps rows and indexes to Store keys, and the `KvScanExec` and
//! `KvAggregateExec` plan nodes read them. Names starting with `Sql` belong to the session
//! and serving layer. [`SqlContext`] runs queries and [`SqlServer`] serves them over Connect.
//! Within a table, [`TableColumnConfig`] declares a column and [`IndexSpec`] declares a
//! secondary index.

pub mod proto;
mod prune;
pub mod server;

mod aggregate;
mod builder;
mod codec;
mod diagnostics;
mod filter;
mod nesting;
mod predicate;
mod scan;
mod schema;
mod session;
mod types;
mod writer;

pub use aggregate::KvAggregateExtensionPlanner;
pub use schema::KvSchema;
pub use server::{sql_stack, SqlConnect, SqlServer};
pub use session::{SqlContext, SqlContextBuilder};
pub use types::{
    CellValue, IndexBackfillEvent, IndexBackfillOptions, IndexBackfillReport, IndexLayout,
    IndexSpec, TableColumnConfig,
};
pub use writer::{BatchWriter, PreparedUpload, UploadReceipt};

#[cfg(test)]
mod tests {
    #![allow(refining_impl_trait)]

    use super::{
        aggregate::*, builder::*, codec::*, diagnostics::*, filter::*, predicate::*, scan::*,
        types::*, writer::*, *,
    };
    use async_trait::async_trait;
    use axum::{
        serve::{Listener, ListenerExt},
        Router,
    };
    use buffa::Message;
    use bytes::Bytes;
    use commonware_codec::Encode;
    use connectrpc::{ConnectError, ConnectRpcService, RequestContext as Context, ServiceRequest};
    use datafusion::{
        arrow::{
            array::{
                BinaryViewArray, Float64Array, Int64Array, LargeBinaryArray, LargeStringArray,
                StringViewArray,
            },
            compute::SortOptions,
            datatypes::{i256, DataType, Field, TimeUnit},
            record_batch::RecordBatch,
        },
        common::{
            config::ConfigOptions, internal_err, DataFusionError, Result as DataFusionResult,
            ScalarValue,
        },
        functions_aggregate::expr_fn::sum,
        logical_expr::{
            async_udf::{AsyncScalarUDF, AsyncScalarUDFImpl},
            col,
            expr::Case,
            in_list, Cast, ColumnarValue, Expr, Operator, ScalarFunctionArgs, ScalarUDF,
            ScalarUDFImpl, Signature, TryCast, Volatility,
        },
        physical_expr::{expressions::Column, LexOrdering, PhysicalSortExpr},
        physical_optimizer::{
            limit_pushdown::LimitPushdown, pushdown_sort::PushdownSort, PhysicalOptimizerRule,
        },
        physical_plan::{
            limit::GlobalLimitExec, sorts::sort::SortExec, ExecutionPlan, SortOrderPushdownResult,
        },
        prelude::{SessionConfig, SessionContext as DataFusionSessionContext},
    };
    use exoware_sdk::{
        common::kv::v1::Entry as ProtoEntry,
        connect_compression_registry,
        keys::{Key, Prefix},
        kv_codec::{decode_stored_row, KvReducedValue, StoredRow},
        log::ingest::v1::{
            PutRequest as ProtoPutRequest, PutResponse as ProtoPutResponse,
            Service as IngestService, ServiceServer as IngestServiceServer,
        },
        parse_range_mode,
        store::query::v1::{
            GetManyFrame as ProtoGetManyFrame, GetManyRequest as ProtoGetManyRequest,
            GetRequest as ProtoGetRequest, GetResponse as ProtoGetResponse,
            RangeFrame as ProtoRangeFrame, RangeManyFrame as ProtoRangeManyFrame,
            RangeManyRequest as ProtoRangeManyRequest, RangeRequest as ProtoRangeRequest,
            ReduceManyFrame as ProtoReduceManyFrame, ReduceManyRequest as ProtoReduceManyRequest,
            ReduceRequest as ProtoReduceRequest, ReduceResponse as ProtoReduceResponse,
            Service as QueryService, ServiceServer as QueryServiceServer,
        },
        transport::set_tcp_nodelay,
        RangeMode, StoreClient, StoreWriteBatchUpload,
    };
    use exoware_server::{
        AtSequence, Batch, BatchCursor, BatchRequest, Query, QueryExtra, QueryResult, QueryState,
        RangeRow, RangeSpec, Sequence,
    };
    use futures::{stream, TryStreamExt};
    use std::{
        collections::{BTreeMap, HashSet},
        num::{NonZeroU8, NonZeroUsize},
        ops::Bound::{Included, Unbounded},
        sync::{
            atomic::{AtomicU64, AtomicUsize, Ordering as AtomicOrdering},
            Arc, Mutex,
        },
        time::Duration,
    };
    use tokio::sync::{mpsc, oneshot, Notify};

    /// Assert EXPLAIN text includes the same `query_stats=...` suffix as [`format_query_stats_explain`].
    fn assert_explain_includes_query_stats_surface(
        explain: &str,
        surface: QueryStatsExplainSurface,
    ) {
        let expected = format!("query_stats={}", format_query_stats_explain(surface));
        assert!(
            explain.contains(&expected),
            "expected EXPLAIN output to include `{expected}`\n{explain}"
        );
    }

    fn simple_int64_model(prefix: u8) -> TableModel {
        let config = KvTableConfig::new(
            prefix,
            vec![TableColumnConfig::new("id", DataType::Int64, false)],
            vec!["id".to_string()],
            vec![],
        )
        .unwrap();
        TableModel::from_config(&config).unwrap()
    }

    /// Builds a primary-key scan over every column, without a row filter.
    fn unfiltered_scan(
        client: StoreClient,
        model: Arc<TableModel>,
        fetch: Option<usize>,
    ) -> KvScanExec {
        let table = KvTable {
            store: client.unprefixed(),
            model,
            index_specs: Arc::new(Vec::new()),
        };
        let state = DataFusionSessionContext::new().state();
        KvScanExec::try_new(&table, &state, None, &[], fetch)
            .expect("unfiltered scan must plan successfully")
    }

    fn key_payload(prefix: &Prefix, key: &Key, offset: usize, len: usize) -> Vec<u8> {
        let payload = prefix.strip(key).expect("key payload");
        payload[offset..offset + len].to_vec()
    }

    fn primary_payload(model: &TableModel, key: &Key, offset: usize, len: usize) -> Vec<u8> {
        key_payload(&model.primary_key_prefix, key, offset, len)
    }

    fn index_payload(spec: &ResolvedIndexSpec, key: &Key, offset: usize, len: usize) -> Vec<u8> {
        key_payload(&spec.prefix, key, offset, len)
    }

    fn matches_primary_key(table_prefix: u8, key: &Key) -> bool {
        primary_key_prefix(table_prefix)
            .expect("primary prefix")
            .matches(key)
    }

    fn matches_secondary_index_key(table_prefix: u8, index_id: u8, key: &Key) -> bool {
        secondary_index_prefix(table_prefix, NonZeroU8::new(index_id).unwrap())
            .expect("secondary prefix")
            .matches(key)
    }

    fn test_model() -> (TableModel, Vec<ResolvedIndexSpec>) {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("region", DataType::Utf8, false),
                TableColumnConfig::new("customer_id", DataType::Int64, false),
                TableColumnConfig::new("order_id", DataType::Int64, false),
                TableColumnConfig::new("amount_cents", DataType::Int64, false),
                TableColumnConfig::new("status", DataType::Utf8, false),
            ],
            vec!["order_id".to_string()],
            vec![
                IndexSpec::new(
                    "region_customer",
                    vec!["region".to_string(), "customer_id".to_string()],
                )
                .expect("valid"),
                IndexSpec::new(
                    "status_customer",
                    vec!["status".to_string(), "customer_id".to_string()],
                )
                .expect("valid"),
            ],
        )
        .expect("valid config");
        let model = TableModel::from_config(&config).expect("model");
        let specs = model
            .resolve_index_specs(&config.index_specs)
            .expect("specs");
        (model, specs)
    }

    fn zorder_test_model() -> (TableModel, Vec<ResolvedIndexSpec>) {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("x", DataType::Int64, false),
                TableColumnConfig::new("y", DataType::Int64, false),
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("value", DataType::Int64, false),
            ],
            vec!["id".to_string()],
            vec![
                IndexSpec::new("xy_lex", vec!["x".to_string(), "y".to_string()])
                    .expect("valid")
                    .with_cover_columns(vec!["value".to_string()]),
                IndexSpec::z_order("xy_z", vec!["x".to_string(), "y".to_string()])
                    .expect("valid")
                    .with_cover_columns(vec!["value".to_string()]),
            ],
        )
        .expect("valid config");
        let model = TableModel::from_config(&config).expect("model");
        let specs = model
            .resolve_index_specs(&config.index_specs)
            .expect("specs");
        (model, specs)
    }

    /// Async identity function over Int64 that has no synchronous implementation.
    #[derive(Debug, PartialEq, Eq, Hash)]
    struct AsyncIdentity {
        signature: Signature,
    }

    impl ScalarUDFImpl for AsyncIdentity {
        fn name(&self) -> &str {
            "async_identity"
        }

        fn signature(&self) -> &Signature {
            &self.signature
        }

        fn return_type(&self, _arg_types: &[DataType]) -> DataFusionResult<DataType> {
            Ok(DataType::Int64)
        }

        fn invoke_with_args(&self, _args: ScalarFunctionArgs) -> DataFusionResult<ColumnarValue> {
            internal_err!("async_identity only runs asynchronously")
        }
    }

    #[async_trait]
    impl AsyncScalarUDFImpl for AsyncIdentity {
        async fn invoke_async_with_args(
            &self,
            args: ScalarFunctionArgs,
        ) -> DataFusionResult<ColumnarValue> {
            Ok(args.args[0].clone())
        }
    }

    /// The scalar function `async_identity`, which only runs asynchronously.
    pub(super) fn async_identity() -> ScalarUDF {
        AsyncScalarUDF::new(Arc::new(AsyncIdentity {
            signature: Signature::exact(vec![DataType::Int64], Volatility::Immutable),
        }))
        .into_scalar_udf()
    }

    pub(super) fn decode_reduce_request(body: &[u8]) -> exoware_sdk::query::ReduceRequest {
        let envelope = connectrpc::envelope::Envelope::decode(&mut bytes::BytesMut::from(body))
            .unwrap()
            .unwrap();
        assert!(!envelope.is_compressed());
        exoware_sdk::query::ReduceRequest::decode_from_slice(&envelope.data).unwrap()
    }

    /// One Reduce request per range of a ReduceMany request body, with that range's params,
    /// so tests can check each range's reduction as they did when each was its own request.
    pub(super) fn decode_reduce_many_request(
        body: &[u8],
    ) -> Vec<exoware_sdk::query::ReduceRequest> {
        let envelope = connectrpc::envelope::Envelope::decode(&mut bytes::BytesMut::from(body))
            .unwrap()
            .unwrap();
        assert!(!envelope.is_compressed());
        let request =
            exoware_sdk::query::ReduceManyRequest::decode_from_slice(&envelope.data).unwrap();
        request
            .ranges
            .into_iter()
            .map(|range| exoware_sdk::query::ReduceRequest {
                start: range.start,
                end: range.end,
                params: Some(request.params[range.params_index as usize].clone()).into(),
                min_sequence_number: request.min_sequence_number,
                ..Default::default()
            })
            .collect()
    }

    #[derive(Clone)]
    struct MockState {
        kv: Arc<Mutex<BTreeMap<Key, Bytes>>>,
        range_calls: Arc<AtomicUsize>,
        range_reduce_calls: Arc<AtomicUsize>,
        sequence_number: Arc<AtomicU64>,
    }

    impl Sequence for MockState {
        fn current_sequence(&self) -> u64 {
            self.sequence_number.load(AtomicOrdering::Relaxed)
        }
    }

    struct MockRangeCursor {
        rows: std::vec::IntoIter<(Bytes, Bytes)>,
    }

    impl BatchCursor for MockRangeCursor {
        type Item = RangeRow;
        async fn next_batch(mut self, request: BatchRequest) -> Result<Batch<Self>, String> {
            let max_items = request.max_items;
            let items: Vec<_> = self.rows.by_ref().take(max_items.get()).collect();
            Ok(Batch {
                items,
                next: (self.rows.len() != 0).then_some(self),
                extra: QueryExtra::new(),
            })
        }
    }

    impl Query for MockState {
        type RangeCursor = MockRangeCursor;
        type LookupCursor = exoware_server::VecLookupCursor;

        async fn get(&self, key: Bytes) -> Result<QueryResult<Option<Bytes>>, String> {
            let values = self.kv.lock().unwrap();
            let sequence_number = self.current_sequence();
            Ok(QueryResult {
                value: values.get(&key).cloned(),
                sequence_number,
                extra: QueryExtra::new(),
            })
        }

        async fn get_many(
            &self,
            keys: Vec<Bytes>,
        ) -> Result<exoware_server::AtSequence<Self::LookupCursor>, String> {
            let values = self.kv.lock().unwrap();
            let sequence_number = self.current_sequence();
            let entries = keys
                .into_iter()
                .map(|key| {
                    let value = values.get(&key).cloned();
                    (key, value)
                })
                .collect();
            Ok(exoware_server::AtSequence {
                value: exoware_server::VecLookupCursor::new(entries, QueryExtra::new()),
                sequence_number,
            })
        }

        async fn range_many(
            &self,
            ranges: Vec<exoware_server::RangeSpec>,
        ) -> Result<exoware_server::AtSequence<Vec<Self::RangeCursor>>, String> {
            // Test data only changes between queries, so each range's own scan reads the
            // same state. ReduceMany reaches this through the server.
            let sequence_number = self.current_sequence();
            let mut scans = Vec::with_capacity(ranges.len());
            for range in ranges {
                scans.push(self.range(range).await?.value);
            }
            Ok(exoware_server::AtSequence {
                value: scans,
                sequence_number,
            })
        }

        async fn range(&self, spec: RangeSpec) -> Result<AtSequence<MockRangeCursor>, String> {
            let RangeSpec {
                start,
                end,
                limit,
                mode,
            } = spec;
            let forward = mode == exoware_server::RangeMode::Forward;
            let values = self.kv.lock().unwrap();
            let sequence_number = self.current_sequence();
            let range = values.range((
                Included(start),
                if end.is_empty() {
                    Unbounded
                } else {
                    Included(end)
                },
            ));
            let rows = if forward {
                range
                    .take(limit)
                    .map(|(key, value)| (key.clone(), value.clone()))
                    .collect::<Vec<_>>()
            } else {
                range
                    .rev()
                    .take(limit)
                    .map(|(key, value)| (key.clone(), value.clone()))
                    .collect()
            };
            Ok(AtSequence {
                value: MockRangeCursor {
                    rows: rows.into_iter(),
                },
                sequence_number,
            })
        }
    }

    fn proto_range_entries_frame(results: Vec<(Key, Vec<u8>)>) -> ProtoRangeFrame {
        ProtoRangeFrame {
            results: results
                .into_iter()
                .map(|(key, value)| ProtoEntry {
                    key,
                    value: value.into(),
                    ..Default::default()
                })
                .collect(),
            detail: Some(query_detail(7)).into(),
            ..Default::default()
        }
    }

    fn query_detail(sequence_number: u64) -> exoware_sdk::store::query::v1::Detail {
        exoware_sdk::store::query::v1::Detail {
            sequence_number,
            extra: Default::default(),
            ..Default::default()
        }
    }

    #[derive(Clone)]
    struct MockIngestConnect {
        state: MockState,
    }

    impl IngestService for MockIngestConnect {
        async fn put(
            &self,
            _ctx: Context,
            request: ServiceRequest<'_, ProtoPutRequest>,
        ) -> connectrpc::ServiceResult<ProtoPutResponse> {
            let mut parsed = Vec::<(Key, Bytes)>::new();
            let wire = request.bytes();
            for kv in request.kvs.iter() {
                parsed.push((wire.slice_ref(kv.key), wire.slice_ref(kv.value)));
            }
            let mut guard = self.state.kv.lock().expect("kv mutex poisoned");
            for (key, value) in parsed.iter() {
                guard.insert(key.clone(), value.clone());
            }
            let seq = self
                .state
                .sequence_number
                .fetch_add(1, AtomicOrdering::SeqCst)
                + 1;
            connectrpc::Response::ok(ProtoPutResponse {
                sequence_number: seq,
                ..Default::default()
            })
        }
    }

    async fn track_query_calls(
        axum::extract::State(state): axum::extract::State<MockState>,
        request: axum::extract::Request,
        next: axum::middleware::Next,
    ) -> axum::response::Response {
        match request.uri().path().rsplit('/').next() {
            Some("Range") => {
                state.range_calls.fetch_add(1, AtomicOrdering::SeqCst);
            }
            Some("Reduce") => {
                state
                    .range_reduce_calls
                    .fetch_add(1, AtomicOrdering::SeqCst);
            }
            // Count each range, as each was one Reduce request before ReduceMany.
            Some("ReduceMany") => {
                let (parts, body) = request.into_parts();
                let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
                state.range_reduce_calls.fetch_add(
                    decode_reduce_many_request(&body).len(),
                    AtomicOrdering::SeqCst,
                );
                return next
                    .run(axum::extract::Request::from_parts(
                        parts,
                        axum::body::Body::from(body),
                    ))
                    .await;
            }
            _ => {}
        }
        next.run(request).await
    }

    async fn spawn_mock_server(state: MockState) -> (String, oneshot::Sender<()>) {
        let connect = ConnectRpcService::new(IngestServiceServer::new(MockIngestConnect {
            state: state.clone(),
        }))
        .with_compression(connect_compression_registry());
        let app = Router::new()
            .route_service(
                "/store.query.v1.Service/{method}",
                exoware_server::query_service(QueryState::new(Arc::new(state.clone()))),
            )
            .fallback_service(connect)
            .layer(axum::middleware::from_fn_with_state(
                state,
                track_query_calls,
            ));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock server")
            .tap_io(set_tcp_nodelay);
        let addr = listener.local_addr().expect("local addr");
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await
                .expect("mock server should run");
        });
        (format!("http://{addr}"), shutdown_tx)
    }

    fn assert_count_scalar(batch: &RecordBatch, col_idx: usize, row_idx: usize, expected: u64) {
        let scalar = ScalarValue::try_from_array(batch.column(col_idx), row_idx)
            .expect("count scalar should decode");
        match scalar {
            ScalarValue::UInt64(Some(value)) => assert_eq!(value, expected),
            ScalarValue::Int64(Some(value)) => assert_eq!(value, expected as i64),
            other => panic!("unexpected count scalar: {other:?}"),
        }
    }

    fn collect_i64_column(batches: &[RecordBatch], col_idx: usize) -> Vec<i64> {
        let mut values = Vec::new();
        for batch in batches {
            for row_idx in 0..batch.num_rows() {
                match ScalarValue::try_from_array(batch.column(col_idx), row_idx)
                    .expect("int64 scalar should decode")
                {
                    ScalarValue::Int64(Some(value)) => values.push(value),
                    other => panic!("unexpected int64 scalar: {other:?}"),
                }
            }
        }
        values
    }

    async fn explain_plan_rows(ctx: &SqlContext, sql: &str) -> Vec<(String, String)> {
        let batches = ctx
            .sql(&format!("EXPLAIN {sql}"))
            .await
            .expect("explain query")
            .collect()
            .await
            .expect("explain collect");
        let mut rows = Vec::new();
        for batch in batches {
            for row_idx in 0..batch.num_rows() {
                let plan_type = scalar_to_string(
                    &ScalarValue::try_from_array(batch.column(0), row_idx).expect("plan type"),
                )
                .expect("plan type string");
                let plan = scalar_to_string(
                    &ScalarValue::try_from_array(batch.column(1), row_idx).expect("plan"),
                )
                .expect("plan string");
                rows.push((plan_type, plan));
            }
        }
        rows
    }

    fn physical_plan_text(rows: &[(String, String)]) -> String {
        rows.iter()
            .filter(|(plan_type, _)| plan_type.contains("physical_plan"))
            .map(|(_, plan)| plan.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[tokio::test]
    async fn explain_reports_primary_key_point_reads() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state).await;
        let client = StoreClient::new(&base_url);

        let schema = KvSchema::new(client.unprefixed())
            .table(
                "orders",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("status", DataType::Utf8, false),
                ],
                vec!["id".to_string()],
                vec![],
            )
            .expect("schema must build");
        let ctx = SqlContext::new(schema.store().clone());
        ctx.register_schema(schema).expect("schema must register");

        // Complete primary-key points are read directly, so the plan reports the key
        // count and needs no row recheck.
        let explain = physical_plan_text(
            &explain_plan_rows(
                &ctx,
                "SELECT id, status FROM orders WHERE id IN (3, 20, 1, 10)",
            )
            .await,
        );
        assert!(explain.contains("mode=primary_key_points"), "{explain}");
        assert!(explain.contains("ranges=4"), "{explain}");
        assert!(explain.contains("row_recheck=false"), "{explain}");
        assert!(explain.contains("full_scan_like=false"), "{explain}");
        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn explain_reports_full_scan_like_primary_key_scan() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state).await;
        let client = StoreClient::new(&base_url);

        let schema = KvSchema::new(client.unprefixed())
            .table(
                "orders",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("status", DataType::Utf8, false),
                    TableColumnConfig::new("amount_cents", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![IndexSpec::new("status_idx", vec!["status".to_string()])
                    .expect("valid")
                    .with_cover_columns(vec!["amount_cents".to_string()])],
            )
            .expect("schema");
        let ctx = SqlContext::new(schema.store().clone());
        ctx.register_schema(schema).expect("register");

        let explain =
            physical_plan_text(&explain_plan_rows(&ctx, "SELECT id, status FROM orders").await);
        assert!(explain.contains("KvScanExec:"));
        assert!(explain.contains("mode=primary_key"));
        assert!(explain.contains("predicate=<none>"));
        assert!(explain.contains("row_recheck=false"));
        assert!(explain.contains("full_scan_like=true"));
        assert_explain_includes_query_stats_surface(
            &explain,
            QueryStatsExplainSurface::StreamedRange,
        );

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn boolean_predicates_use_index_ranges_and_reduce() {
        use datafusion::{arrow::array::BooleanArray, datasource::MemTable};

        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state.clone()).await;
        let client = StoreClient::new(&base_url);
        let mut schema = KvSchema::new(client.unprefixed());
        for (name, nullable) in [("flags", false), ("nullable_flags", true)] {
            schema = schema
                .table(
                    name,
                    vec![
                        TableColumnConfig::new("id", DataType::Int64, false),
                        TableColumnConfig::new("b", DataType::Boolean, nullable),
                    ],
                    vec!["id".into()],
                    if nullable {
                        vec![]
                    } else {
                        vec![IndexSpec::new("b_idx", vec!["b".into()]).unwrap()]
                    },
                )
                .unwrap();
        }
        let native = DataFusionSessionContext::new();

        // Write the same rows to the Store and to in-memory tables that serve as the reference.
        let mut writer = schema.batch_writer();
        for (name, table) in schema.tables() {
            let mut values = vec![Some(false), Some(true)];
            if name == "nullable_flags" {
                values.push(None);
            }
            for (id, value) in values.iter().enumerate() {
                writer
                    .insert(
                        name,
                        vec![
                            CellValue::Int64(id as i64),
                            value.map_or(CellValue::Null, CellValue::Boolean),
                        ],
                    )
                    .unwrap();
            }
            let batch = RecordBatch::try_new(
                table.model.schema.clone(),
                vec![
                    Arc::new(Int64Array::from_iter_values(0..values.len() as i64)),
                    Arc::new(BooleanArray::from(values)),
                ],
            )
            .unwrap();
            native
                .register_table(
                    name,
                    Arc::new(MemTable::try_new(batch.schema(), vec![vec![batch]]).unwrap()),
                )
                .unwrap();
        }
        writer.flush().await.unwrap();
        let ctx = SqlContext::new(client.unprefixed());
        ctx.register_schema(schema).unwrap();

        // Each Boolean predicate matches DataFusion, and on the indexed table it reads a
        // constrained range of the index.
        for table in ["flags", "nullable_flags"] {
            for predicate in [
                "b",
                "b = true",
                "NOT b",
                "b = false",
                "b IS TRUE",
                "b IS FALSE",
            ] {
                let sql = format!("SELECT id FROM {table} WHERE {predicate} ORDER BY id");
                let actual = ctx.sql(&sql).await.unwrap().collect().await.unwrap();
                let expected = native.sql(&sql).await.unwrap().collect().await.unwrap();
                assert_eq!(
                    collect_i64_column(&actual, 0),
                    collect_i64_column(&expected, 0)
                );
                if table == "flags" {
                    let plan = physical_plan_text(&explain_plan_rows(&ctx, &sql).await);
                    assert!(
                        plan.contains("secondary_index(b_idx, lexicographic)"),
                        "{plan}"
                    );
                    assert!(!plan.contains("predicate=<none>"), "{plan}");
                    assert!(!plan.contains("full_scan_like=true"), "{plan}");
                }
            }

            // A count under a Boolean predicate runs as a Reduce without reading rows.
            let sql = format!("SELECT COUNT(*) FROM {table} WHERE b");
            let plan = physical_plan_text(&explain_plan_rows(&ctx, &sql).await);
            assert!(plan.contains("KvAggregateExec"), "{plan}");
            state.range_calls.store(0, AtomicOrdering::SeqCst);
            state.range_reduce_calls.store(0, AtomicOrdering::SeqCst);
            let actual = ctx.sql(&sql).await.unwrap().collect().await.unwrap();
            assert_count_scalar(&actual[0], 0, 0, 1);
            assert_eq!(state.range_calls.load(AtomicOrdering::SeqCst), 0);
            assert!(state.range_reduce_calls.load(AtomicOrdering::SeqCst) > 0);
        }
        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn literal_predicates_skip_store_reads_for_contradictions() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state.clone()).await;
        let client = StoreClient::new(&base_url);
        let schema = KvSchema::new(client.unprefixed())
            .table(
                "t",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("s", DataType::Utf8, false),
                    TableColumnConfig::new("x", DataType::Int64, false),
                ],
                vec!["id".into()],
                vec![],
            )
            .unwrap();
        let mut writer = schema.batch_writer();
        writer
            .insert(
                "t",
                vec![
                    CellValue::Int64(1),
                    CellValue::Utf8("a".into()),
                    CellValue::Int64(7),
                ],
            )
            .unwrap();
        writer.flush().await.unwrap();
        let ctx = SqlContext::new(client.unprefixed());
        ctx.register_schema(schema).unwrap();

        // Contradictory equalities on a value column plan an empty scan and read nothing.
        let sql = "SELECT id FROM t WHERE s = 'a' AND s = 'b'";
        let plan = physical_plan_text(&explain_plan_rows(&ctx, sql).await);
        assert!(plan.contains("mode=empty"), "{plan}");
        assert!(plan.contains("ranges=0"), "{plan}");
        let batches = ctx.sql(sql).await.unwrap().collect().await.unwrap();
        assert!(batches.iter().all(|batch| batch.num_rows() == 0));
        assert_eq!(state.range_calls.load(AtomicOrdering::SeqCst), 0);

        // A contradictory aggregate returns a zero count and a null sum without a range read.
        let batches = ctx
            .sql("SELECT COUNT(*), SUM(x) FROM t WHERE id = 1 AND id = 2")
            .await
            .unwrap()
            .collect()
            .await
            .unwrap();
        assert_count_scalar(&batches[0], 0, 0, 0);
        assert_eq!(
            ScalarValue::try_from_array(batches[0].column(1), 0).unwrap(),
            ScalarValue::Int64(None)
        );
        assert_eq!(state.range_calls.load(AtomicOrdering::SeqCst), 0);
        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn exclusive_float_bounds_keep_limit_requests_bounded() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state.clone()).await;
        let client = StoreClient::new(&base_url);
        let tables = [
            ("one_boundary", 1, true),
            ("many_boundaries", 64, true),
            ("reverse_rows", 64, false),
        ];
        let mut schema = KvSchema::new(client.unprefixed());
        for (name, _, indexed) in tables {
            schema = schema
                .table(
                    name,
                    vec![
                        TableColumnConfig::new("id", DataType::Int64, false),
                        TableColumnConfig::new("x", DataType::Float64, false),
                    ],
                    vec!["id".into()],
                    if indexed {
                        vec![IndexSpec::new("x_idx", vec!["x".into()]).unwrap()]
                    } else {
                        vec![]
                    },
                )
                .unwrap();
        }

        // Each table holds one row at 0.0, `boundary_rows` rows at 1.0, and one row at 2.0.
        let mut writer = schema.batch_writer();
        for (name, boundary_rows, _) in tables {
            for id in 0..=boundary_rows + 1 {
                let x = if id == 0 {
                    0.0
                } else if id == boundary_rows + 1 {
                    2.0
                } else {
                    1.0
                };
                writer
                    .insert(name, vec![CellValue::Int64(id), CellValue::Float64(x)])
                    .unwrap();
            }
        }
        writer.flush().await.unwrap();
        let ctx = SqlContext::new(client.unprefixed());
        ctx.register_schema(schema).unwrap();

        // A strict bound's index range also holds the rows equal to the bound, so the LIMIT
        // does not size the request, and one request serves any number of boundary rows.
        let mut request_counts = Vec::new();
        let mut plans = Vec::new();
        for (name, boundary_rows, _) in &tables[..2] {
            for (predicate, expected) in [("x > 1.0", boundary_rows + 1), ("x < 1.0", 0)] {
                let sql = format!("SELECT id FROM {name} WHERE {predicate} LIMIT 1");
                state.range_calls.store(0, AtomicOrdering::SeqCst);
                let batches = ctx.sql(&sql).await.unwrap().collect().await.unwrap();
                assert_eq!(collect_i64_column(&batches, 0), vec![expected]);
                request_counts.push(state.range_calls.load(AtomicOrdering::SeqCst));
                plans.push(physical_plan_text(&explain_plan_rows(&ctx, &sql).await));
            }
        }
        assert_eq!(request_counts[0], request_counts[2], "{request_counts:?}");
        assert!(
            request_counts.iter().all(|&count| count == 1),
            "{request_counts:?}"
        );
        for plan in plans {
            assert!(
                plan.contains("secondary_index(x_idx, lexicographic)"),
                "{plan}"
            );
            assert!(plan.contains("exact=false, row_recheck=true"), "{plan}");
        }

        // A reverse primary-key scan rechecks the bound on each row and also needs one request.
        let sql = "SELECT id FROM reverse_rows WHERE x < 1.0 ORDER BY id DESC LIMIT 1";
        let plan = physical_plan_text(&explain_plan_rows(&ctx, sql).await);
        assert!(plan.contains("direction=Some(Reverse)"), "{plan}");
        assert!(plan.contains("exact=false, row_recheck=true"), "{plan}");
        state.range_calls.store(0, AtomicOrdering::SeqCst);
        let batches = ctx.sql(sql).await.unwrap().collect().await.unwrap();
        assert_eq!(collect_i64_column(&batches, 0), vec![0]);
        assert_eq!(state.range_calls.load(AtomicOrdering::SeqCst), 1);
        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn explain_reports_secondary_index_scan_and_row_recheck() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state).await;
        let client = StoreClient::new(&base_url);

        let schema = KvSchema::new(client.unprefixed())
            .table(
                "orders",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("status", DataType::Utf8, false),
                    TableColumnConfig::new("amount_cents", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![IndexSpec::new("status_idx", vec!["status".to_string()])
                    .expect("valid")
                    .with_cover_columns(vec!["amount_cents".to_string()])],
            )
            .expect("schema");
        let ctx = SqlContext::new(schema.store().clone());
        ctx.register_schema(schema).expect("register");

        let explain = physical_plan_text(
            &explain_plan_rows(
                &ctx,
                "SELECT id, status, amount_cents FROM orders \
                 WHERE status = 'open' AND amount_cents >= 5",
            )
            .await,
        );
        assert!(explain.contains("KvScanExec:"));
        assert!(explain.contains("mode=secondary_index(status_idx, lexicographic)"));
        assert!(explain.contains("predicate=status = 'open' AND amount_cents >= 5"));
        assert!(explain.contains("exact=false"));
        assert!(explain.contains("row_recheck=true"));
        assert!(explain.contains("full_scan_like=false"));
        assert_explain_includes_query_stats_surface(
            &explain,
            QueryStatsExplainSurface::StreamedRange,
        );

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn explain_reports_zorder_secondary_index_scan() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state).await;
        let client = StoreClient::new(&base_url);

        let schema = KvSchema::new(client.unprefixed())
            .table(
                "points",
                vec![
                    TableColumnConfig::new("x", DataType::Int64, false),
                    TableColumnConfig::new("y", DataType::Int64, false),
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("value", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![
                    IndexSpec::z_order("xy_z", vec!["x".to_string(), "y".to_string()])
                        .expect("valid")
                        .with_cover_columns(vec!["value".to_string()]),
                ],
            )
            .expect("schema");
        let ctx = SqlContext::new(schema.store().clone());
        ctx.register_schema(schema).expect("register");

        let explain = physical_plan_text(
            &explain_plan_rows(
                &ctx,
                "SELECT id, value FROM points \
                 WHERE x >= 1 AND x <= 2 AND y >= 1 AND y <= 2",
            )
            .await,
        );
        assert!(explain.contains("KvScanExec:"));
        assert!(explain.contains("mode=secondary_index(xy_z, z_order)"));
        assert!(explain.contains("exact=false"));
        assert!(explain.contains("row_recheck=true"));

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn explain_reports_aggregate_pushdown_access_path_details() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state).await;
        let client = StoreClient::new(&base_url);

        let schema = KvSchema::new(client.unprefixed())
            .table(
                "orders",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("status", DataType::Utf8, false),
                    TableColumnConfig::new("amount_cents", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![IndexSpec::new("status_idx", vec!["status".to_string()])
                    .expect("valid")
                    .with_cover_columns(vec!["amount_cents".to_string()])],
            )
            .expect("schema");
        let ctx = SqlContext::new(schema.store().clone());
        ctx.register_schema(schema).expect("register");

        let explain = physical_plan_text(
            &explain_plan_rows(
                &ctx,
                "SELECT status, SUM(amount_cents) AS total_cents \
                 FROM orders WHERE status = 'open' GROUP BY status",
            )
            .await,
        );
        assert!(explain.contains("KvAggregateExec:"));
        assert!(explain.contains("grouped=true"));
        assert!(explain.contains("job0{mode=secondary_index(status_idx, lexicographic)"));
        assert!(explain.contains("predicate=status = 'open'"));
        assert!(explain.contains("exact=true, row_recheck=false"));
        assert_explain_includes_query_stats_surface(&explain, QueryStatsExplainSurface::ReduceMany);

        let _ = shutdown_tx.send(());
    }

    #[test]
    fn index_spec_constructor_sets_name_and_keys_and_rejects_empty_arguments() {
        let spec = IndexSpec::new(
            "status_customer",
            vec!["status".to_string(), "customer_id".to_string()],
        )
        .expect("valid index spec");
        assert_eq!(spec.name(), "status_customer");
        assert_eq!(spec.key_columns(), &["status", "customer_id"]);
        assert!(spec.cover_columns().is_empty());
        assert!(matches!(
            IndexSpec::new(" ", vec!["status".to_string()]),
            Err(DataFusionError::Plan(msg)) if msg == "index name must not be empty"
        ));
        assert!(matches!(
            IndexSpec::new("status_customer", vec![]),
            Err(DataFusionError::Plan(msg)) if msg == "key_columns must not be empty"
        ));
    }

    #[test]
    fn index_spec_cover_columns_are_configurable_in_code() {
        let spec = IndexSpec::new("status_customer", vec!["status".to_string()])
            .expect("valid")
            .with_cover_columns(vec!["amount_cents".to_string()]);
        assert_eq!(spec.key_columns(), &["status"]);
        assert_eq!(spec.cover_columns(), &["amount_cents"]);
    }

    #[test]
    fn describe_in_list_places_truncation_ellipsis_inside_parentheses() {
        let rendered = describe_in_list((1..=6).map(|v| v.to_string()));
        assert_eq!(rendered, "IN (1, 2, 3, 4, 5, ...)");
    }

    #[test]
    fn normalize_sum_case_then_one_preserves_sum_semantics() {
        let (model, _) = test_model();
        let argument = normalize_case_then_expr(
            AggregatePushdownFunction::Sum,
            &Expr::Literal(ScalarValue::Int64(Some(1)), None),
            &model,
        )
        .expect("normalize");
        assert_eq!(
            argument,
            AggregatePushdownArgument::Expr(PushdownValueExpr::Literal(KvReducedValue::Int64(1)))
        );
    }

    #[test]
    fn normalize_count_case_then_literal_uses_countall_optimization() {
        let (model, _) = test_model();
        let case_expr = Expr::Case(datafusion::logical_expr::expr::Case {
            expr: None,
            when_then_expr: vec![(
                Box::new(col("status").eq(Expr::Literal(
                    ScalarValue::Utf8(Some("open".to_string())),
                    None,
                ))),
                Box::new(Expr::Literal(
                    ScalarValue::Utf8(Some("yes".to_string())),
                    None,
                )),
            )],
            else_expr: Some(Box::new(Expr::Literal(ScalarValue::Utf8(None), None))),
        });

        let (argument, filter) =
            normalize_aggregate_argument(AggregatePushdownFunction::Count, &case_expr, &model)
                .expect("normalize");
        assert_eq!(argument, AggregatePushdownArgument::CountAll);
        assert!(filter.is_some());
    }

    #[test]
    fn cast_case_normalization_preserves_casts_and_eligibility() {
        // `make_case` builds a CASE with one `status = 'open'` branch, and every accepted form
        // must return that condition as its guard.
        let (model, _) = test_model();
        let guard = col("status").eq(Expr::Literal(
            ScalarValue::Utf8(Some("open".to_string())),
            None,
        ));
        let make_case = |then_expr: Expr, else_expr: Option<Expr>| {
            Expr::Case(Case {
                expr: None,
                when_then_expr: vec![(Box::new(guard.clone()), Box::new(then_expr))],
                else_expr: else_expr.map(Box::new),
            })
        };
        let normalize = |func, expr: &Expr| normalize_case_aggregate_argument(func, expr, &model);
        let null = Expr::Literal(ScalarValue::Int64(None), None);

        for try_cast in [false, true] {
            // Every form is checked under both CAST and TRY_CAST to Float64.
            let cast = |expr| {
                if try_cast {
                    Expr::TryCast(TryCast::new(Box::new(expr), DataType::Float64))
                } else {
                    Expr::Cast(Cast::new(Box::new(expr), DataType::Float64))
                }
            };

            // A null ELSE can be discarded, but the cast on each value must survive.
            for else_expr in [
                None,
                Some(null.clone()),
                Some(null.clone().alias("missing")),
            ] {
                let case = make_case(col("amount_cents"), else_expr);
                for expr in [
                    cast(case.clone()),
                    cast(case.alias("value")).alias("cast_value"),
                ] {
                    assert_eq!(
                        normalize(AggregatePushdownFunction::Sum, &expr),
                        Some((
                            AggregatePushdownArgument::Expr(PushdownValueExpr::CastFloat64(
                                Box::new(PushdownValueExpr::Column(3)),
                            )),
                            guard.clone(),
                        )),
                        "{expr:?}",
                    );
                }
            }

            // Eligibility is syntactic, so a cast null ELSE is rejected like a non-null ELSE.
            // A nested cast or THEN branches with different arguments are also rejected.
            let mut unequal = make_case(col("amount_cents"), None);
            let Expr::Case(case) = &mut unequal else {
                unreachable!()
            };
            case.when_then_expr.push((
                Box::new(col("customer_id").eq(Expr::Literal(ScalarValue::Int64(Some(1)), None))),
                Box::new(col("order_id")),
            ));
            for expr in [
                cast(make_case(
                    col("amount_cents"),
                    Some(Expr::Literal(ScalarValue::Int64(Some(0)), None)),
                )),
                cast(make_case(col("amount_cents"), Some(cast(null.clone())))),
                cast(cast(make_case(col("amount_cents"), None))),
                cast(unequal),
            ] {
                assert_eq!(
                    normalize(AggregatePushdownFunction::Sum, &expr),
                    None,
                    "{expr:?}"
                );
            }

            // COUNT counts every guarded row for an uncast non-null literal, but a cast literal
            // compiles as a value expression.
            let expr = cast(make_case(
                Expr::Literal(ScalarValue::Int64(Some(1)), None),
                None,
            ));
            assert_eq!(
                normalize(AggregatePushdownFunction::Count, &expr),
                Some((
                    AggregatePushdownArgument::Expr(PushdownValueExpr::CastFloat64(Box::new(
                        PushdownValueExpr::Literal(KvReducedValue::Int64(1)),
                    ))),
                    guard.clone(),
                )),
            );
        }
    }

    #[test]
    fn reduced_value_to_scalar_preserves_timestamp_timezone_label() {
        let tz: Arc<str> = Arc::from("America/New_York");
        let scalar = reduced_value_to_scalar(
            Some(KvReducedValue::Timestamp(1_700_000_000_000_000)),
            &DataType::Timestamp(TimeUnit::Microsecond, Some(tz.clone())),
        )
        .expect("timestamp scalar");
        assert_eq!(
            scalar,
            ScalarValue::TimestampMicrosecond(Some(1_700_000_000_000_000), Some(tz))
        );
    }

    #[test]
    fn index_spec_cover_pk_column_is_rejected() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("status", DataType::Utf8, false),
            ],
            vec!["id".to_string()],
            vec![IndexSpec::new("status_idx", vec!["status".to_string()])
                .expect("valid")
                .with_cover_columns(vec!["id".to_string()])],
        )
        .expect("valid config");
        let model = TableModel::from_config(&config).expect("model");
        let err = model
            .resolve_index_specs(&config.index_specs)
            .expect_err("covering a PK column must be rejected");
        assert!(err.contains("primary key column"));
    }

    #[test]
    fn access_plan_requires_cover_columns_for_index_scan() {
        let (model, _) = test_model();
        let predicate = QueryPredicate::default();
        let projection = Some(vec![
            *model.columns_by_name.get("order_id").unwrap(),
            *model.columns_by_name.get("amount_cents").unwrap(),
        ]);
        let plan = ScanAccessPlan::new(&model, &projection, &predicate);

        let no_cover = IndexSpec::new("status_idx", vec!["status".to_string()]).unwrap();
        let with_cover = IndexSpec::new("status_idx", vec!["status".to_string()])
            .unwrap()
            .with_cover_columns(vec!["amount_cents".to_string()]);
        let no_cover_resolved = model.resolve_index_specs(&[no_cover]).unwrap();
        let with_cover_resolved = model.resolve_index_specs(&[with_cover]).unwrap();

        assert!(!plan.index_covers_required_non_pk(&no_cover_resolved[0]));
        assert!(plan.index_covers_required_non_pk(&with_cover_resolved[0]));
    }

    #[test]
    fn choose_index_plan_prefers_longer_prefix() {
        let (model, specs) = test_model();
        let region_idx = *model.columns_by_name.get("region").unwrap();
        let customer_idx = *model.columns_by_name.get("customer_id").unwrap();
        let mut predicate = QueryPredicate::default();
        predicate.constraints.insert(
            region_idx,
            PredicateConstraint::StringEq("us-east".to_string()),
        );
        predicate.constraints.insert(
            customer_idx,
            PredicateConstraint::IntRange {
                min: Some(10),
                max: Some(20),
            },
        );
        let access_plan = ScanAccessPlan::new(&model, &Some(vec![]), &predicate);
        let plan = predicate
            .choose_index_plan(&model, &specs, &access_plan, exoware_sdk::keys::MAX_KEY_LEN)
            .expect("exists");
        assert_eq!(plan.spec_idx, 0);
        assert_eq!(plan.constrained_prefix_len, 2);
    }

    #[test]
    fn choose_index_plan_prefers_covering_index_when_prefix_strength_ties() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("status", DataType::Utf8, false),
                TableColumnConfig::new("amount_cents", DataType::Int64, false),
            ],
            vec!["id".to_string()],
            vec![
                IndexSpec::new("status_plain", vec!["status".to_string()]).expect("valid"),
                IndexSpec::new("status_covering", vec!["status".to_string()])
                    .expect("valid")
                    .with_cover_columns(vec!["amount_cents".to_string()]),
            ],
        )
        .expect("config");
        let model = TableModel::from_config(&config).expect("model");
        let specs = model
            .resolve_index_specs(&config.index_specs)
            .expect("specs");
        let status_idx = *model.columns_by_name.get("status").unwrap();
        let amount_idx = *model.columns_by_name.get("amount_cents").unwrap();
        let mut predicate = QueryPredicate::default();
        predicate.constraints.insert(
            status_idx,
            PredicateConstraint::StringEq("open".to_string()),
        );
        predicate.constraints.insert(
            amount_idx,
            PredicateConstraint::IntRange {
                min: Some(10),
                max: None,
            },
        );

        let access_plan = ScanAccessPlan::new(&model, &Some(vec![]), &predicate);
        let plan = predicate
            .choose_index_plan(&model, &specs, &access_plan, exoware_sdk::keys::MAX_KEY_LEN)
            .expect("exists");
        assert_eq!(specs[plan.spec_idx].name, "status_covering");
    }

    #[test]
    fn choose_index_plan_prefers_zorder_for_multi_column_box_constraints() {
        let (model, specs) = zorder_test_model();
        let x_idx = *model.columns_by_name.get("x").unwrap();
        let y_idx = *model.columns_by_name.get("y").unwrap();
        let mut predicate = QueryPredicate::default();
        predicate.constraints.insert(
            x_idx,
            PredicateConstraint::IntRange {
                min: Some(1),
                max: Some(2),
            },
        );
        predicate.constraints.insert(
            y_idx,
            PredicateConstraint::IntRange {
                min: Some(1),
                max: Some(2),
            },
        );

        let access_plan = ScanAccessPlan::new(&model, &Some(vec![]), &predicate);
        let plan = predicate
            .choose_index_plan(&model, &specs, &access_plan, exoware_sdk::keys::MAX_KEY_LEN)
            .expect("exists");
        assert_eq!(specs[plan.spec_idx].name, "xy_z");
        assert_eq!(specs[plan.spec_idx].layout, IndexLayout::ZOrder);
        assert_eq!(plan.constrained_column_count, 2);
    }

    #[test]
    fn index_range_budget_counts_distinct_combinations_and_keeps_fallbacks() {
        let (model, _) = zorder_test_model();
        for layout in [IndexLayout::Lexicographic, IndexLayout::ZOrder] {
            // The composite `xy` index takes each layout in turn, and the single-column `x`
            // index offers a narrower fallback.
            let specs = model
                .resolve_index_specs(&[
                    IndexSpec::new("xy", vec!["x".into(), "y".into()])
                        .unwrap()
                        .with_layout(layout),
                    IndexSpec::new("x", vec!["x".into()]).unwrap(),
                ])
                .unwrap();
            for y_count in [64, 65] {
                // Duplicate SQL literals do not consume additional range budget.
                let filters = [("x", 64), ("y", y_count)].map(|(name, count)| {
                    in_list(
                        col(name),
                        (0..count)
                            .chain(0..count)
                            .map(|n| Expr::Literal(ScalarValue::Int64(Some(n)), None))
                            .collect(),
                        false,
                    )
                });
                let predicate = QueryPredicate::from_filters(&filters, &model);
                let ranges = match layout {
                    IndexLayout::Lexicographic => {
                        predicate.expand_index_ranges(&model, &specs[0], 2)
                    }
                    IndexLayout::ZOrder => predicate.expand_zorder_index_ranges(&model, &specs[0]),
                };
                let access = ScanAccessPlan::new(&model, &Some(vec![]), &predicate);
                let plan = predicate
                    .choose_index_plan(&model, &specs, &access, exoware_sdk::keys::MAX_KEY_LEN)
                    .unwrap();
                if y_count == 64 {
                    // 64 distinct values per column expand to exactly the 4096-range budget.
                    assert_eq!(ranges.unwrap().len(), 4096);
                    assert_eq!(plan.spec_idx, 0);
                } else {
                    // An oversized product disqualifies only that index. Another
                    // index, or primary-key access, must remain available.
                    assert_eq!(ranges.unwrap_err(), "index range budget exceeded");
                    assert_eq!(plan.spec_idx, 1);
                    assert!(predicate
                        .choose_index_plan(
                            &model,
                            &specs[..1],
                            &access,
                            exoware_sdk::keys::MAX_KEY_LEN
                        )
                        .is_none());
                }
            }
        }
    }

    #[test]
    fn index_range_expansion_matches_one_range_per_value() {
        let (model, specs) = test_model();
        let column = |name| *model.columns_by_name.get(name).unwrap();
        let strings = |label: &str, count| {
            (0..count)
                .map(|i| format!("{label}{i:04}"))
                .collect::<Vec<_>>()
        };

        // A full-budget IN list on the leading index column, a range on the second, an IN list
        // on a column outside the index, and a primary-key range that bounds the key suffix.
        let mut predicate = QueryPredicate::default();
        predicate.constraints.extend([
            (
                column("region"),
                PredicateConstraint::StringIn(strings("region", 4096)),
            ),
            (
                column("customer_id"),
                PredicateConstraint::IntRange {
                    min: Some(10),
                    max: Some(20),
                },
            ),
            (
                column("status"),
                PredicateConstraint::StringIn(strings("status", 64)),
            ),
            (
                column("order_id"),
                PredicateConstraint::IntRange {
                    min: Some(100),
                    max: None,
                },
            ),
        ]);

        // Expanding the product must equal expanding each value on its own.
        let ranges = predicate.expand_index_ranges(&model, &specs[0], 2).unwrap();
        let mut single = predicate.clone();
        let expected = strings("region", 4096)
            .into_iter()
            .flat_map(|region| {
                single
                    .constraints
                    .insert(column("region"), PredicateConstraint::StringEq(region));
                single.expand_index_ranges(&model, &specs[0], 2).unwrap()
            })
            .collect::<Vec<_>>();
        assert_eq!(ranges.len(), 4096);
        assert_eq!(ranges, expected);

        // The z-order expansion shares the same overlay loop.
        let (model, specs) = zorder_test_model();
        let column = |name| *model.columns_by_name.get(name).unwrap();
        let point = |v| PredicateConstraint::IntRange {
            min: Some(v),
            max: Some(v),
        };
        let mut predicate = QueryPredicate::default();
        predicate.constraints.extend([
            (column("x"), PredicateConstraint::IntIn((0..64).collect())),
            (column("y"), PredicateConstraint::IntIn((0..64).collect())),
            (
                column("id"),
                PredicateConstraint::IntRange {
                    min: None,
                    max: Some(500),
                },
            ),
        ]);
        let ranges = predicate
            .expand_zorder_index_ranges(&model, &specs[1])
            .unwrap();
        let mut single = predicate.clone();
        let mut expected = Vec::new();
        for x in 0..64 {
            for y in 0..64 {
                single.constraints.insert(column("x"), point(x));
                single.constraints.insert(column("y"), point(y));
                expected.extend(
                    single
                        .expand_zorder_index_ranges(&model, &specs[1])
                        .unwrap(),
                );
            }
        }
        assert_eq!(ranges.len(), 4096);
        assert_eq!(ranges, expected);
    }

    #[test]
    fn secondary_index_key_round_trip() {
        let (model, specs) = test_model();
        let row = KvRow {
            values: vec![
                CellValue::Utf8("us-east".to_string()),
                CellValue::Int64(42),
                CellValue::Int64(9001),
                CellValue::Int64(1500),
                CellValue::Utf8("open".to_string()),
            ],
        };
        let key = encode_secondary_index_key(model.table_prefix, &specs[0], &model, &row)
            .expect("encode");
        let decoded = decode_secondary_index_key(model.table_prefix, &specs[0], &model, &key)
            .expect("decode");
        let region_idx = *model.columns_by_name.get("region").unwrap();
        let customer_idx = *model.columns_by_name.get("customer_id").unwrap();
        assert!(matches!(
            decoded.values.get(&region_idx),
            Some(CellValue::Utf8(v)) if v == "us-east"
        ));
        assert!(matches!(
            decoded.values.get(&customer_idx),
            Some(CellValue::Int64(v)) if *v == 42
        ));
        assert!(matches!(
            &decoded.primary_key_values[0],
            CellValue::Int64(9001)
        ));
        let expected_pk = encode_primary_key_from_row(model.table_prefix, &row, &model)
            .expect("primary key should encode");
        assert_eq!(decoded.primary_key, expected_pk);
    }

    #[test]
    fn zorder_secondary_index_key_round_trip() {
        let (model, specs) = zorder_test_model();
        let row = KvRow {
            values: vec![
                CellValue::Int64(2),
                CellValue::Int64(1),
                CellValue::Int64(42),
                CellValue::Int64(900),
            ],
        };
        let key = encode_secondary_index_key(model.table_prefix, &specs[1], &model, &row)
            .expect("encode");
        let decoded = decode_secondary_index_key(model.table_prefix, &specs[1], &model, &key)
            .expect("decode");
        let x_idx = *model.columns_by_name.get("x").unwrap();
        let y_idx = *model.columns_by_name.get("y").unwrap();
        assert!(matches!(
            decoded.values.get(&x_idx),
            Some(CellValue::Int64(v)) if *v == 2
        ));
        assert!(matches!(
            decoded.values.get(&y_idx),
            Some(CellValue::Int64(v)) if *v == 1
        ));
        assert!(matches!(
            &decoded.primary_key_values[0],
            CellValue::Int64(42)
        ));
    }

    #[test]
    fn table_config_supports_non_orders_schema() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("tenant", DataType::Utf8, false),
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("score", DataType::Int64, false),
            ],
            vec!["id".to_string()],
            vec![IndexSpec::new(
                "tenant_score",
                vec!["tenant".to_string(), "score".to_string()],
            )
            .expect("valid")],
        )
        .expect("schema agnostic config should be valid");
        assert_eq!(config.primary_key_columns, vec!["id".to_string()]);
        assert_eq!(config.columns.len(), 3);
    }

    #[test]
    fn table_config_accepts_float64_column() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("price", DataType::Float64, false),
            ],
            vec!["id".to_string()],
            vec![],
        )
        .expect("Float64 column should be accepted");
        assert_eq!(config.columns.len(), 2);
    }

    #[test]
    fn table_config_accepts_boolean_column() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("active", DataType::Boolean, false),
            ],
            vec!["id".to_string()],
            vec![],
        )
        .expect("Boolean column should be accepted");
        assert_eq!(config.columns.len(), 2);
    }

    #[test]
    fn build_projected_batch_uses_large_utf8_type() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("name", DataType::LargeUtf8, false),
            ],
            vec!["id".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let rows = vec![KvRow {
            values: vec![CellValue::Int64(1), CellValue::Utf8("hello".to_string())],
        }];
        let batch = build_projected_batch(&rows, &model, &model.schema, &None).unwrap();
        assert_eq!(batch.column(1).data_type(), &DataType::LargeUtf8);
        let values = batch
            .column(1)
            .as_any()
            .downcast_ref::<LargeStringArray>()
            .expect("must build LargeStringArray");
        assert_eq!(values.value(0), "hello");
    }

    #[test]
    fn build_projected_batch_uses_utf8_view_type() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("name", DataType::Utf8View, false),
            ],
            vec!["id".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let rows = vec![KvRow {
            values: vec![CellValue::Int64(1), CellValue::Utf8("hello".to_string())],
        }];
        let batch = build_projected_batch(&rows, &model, &model.schema, &None).unwrap();
        assert_eq!(batch.column(1).data_type(), &DataType::Utf8View);
        let values = batch
            .column(1)
            .as_any()
            .downcast_ref::<StringViewArray>()
            .expect("must build StringViewArray");
        assert_eq!(values.value(0), "hello");
    }

    #[test]
    fn build_projected_batch_uses_large_binary_type() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("payload", DataType::LargeBinary, false),
            ],
            vec!["id".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let rows = vec![KvRow {
            values: vec![CellValue::Int64(1), CellValue::Binary(vec![1, 2, 3])],
        }];
        let batch = build_projected_batch(&rows, &model, &model.schema, &None).unwrap();
        assert_eq!(batch.column(1).data_type(), &DataType::LargeBinary);
        let values = batch
            .column(1)
            .as_any()
            .downcast_ref::<LargeBinaryArray>()
            .expect("must build LargeBinaryArray");
        assert_eq!(values.value(0), &[1, 2, 3]);
    }

    #[test]
    fn build_projected_batch_uses_binary_view_type() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("payload", DataType::BinaryView, false),
            ],
            vec!["id".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let rows = vec![KvRow {
            values: vec![CellValue::Int64(1), CellValue::Binary(vec![1, 2, 3])],
        }];
        let batch = build_projected_batch(&rows, &model, &model.schema, &None).unwrap();
        assert_eq!(batch.column(1).data_type(), &DataType::BinaryView);
        let values = batch
            .column(1)
            .as_any()
            .downcast_ref::<BinaryViewArray>()
            .expect("must build BinaryViewArray");
        assert_eq!(values.value(0), &[1, 2, 3]);
    }

    #[test]
    fn binary_column_rejected_in_primary_key() {
        let error = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Binary, false),
                TableColumnConfig::new("data", DataType::Utf8, true),
            ],
            vec!["id".to_string()],
            vec![],
        )
        .expect_err("Binary primary key must be rejected");
        assert!(
            error.contains("must be Int64, UInt64, Utf8, or FixedSizeBinary"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn binary_column_rejected_in_index() {
        let result = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("body", DataType::Binary, false),
            ],
            vec!["id".to_string()],
            vec![IndexSpec::new("body_idx", vec!["body".to_string()]).unwrap()],
        );
        assert!(
            result.is_err() || {
                let config = result.unwrap();
                let model = TableModel::from_config(&config).unwrap();
                model.resolve_index_specs(&config.index_specs).is_err()
            }
        );
    }

    /// Binary predicates are never pushed down: no ordered key encoding exists
    /// for variable-length bytes, so filters stay with DataFusion over a scan.
    #[test]
    fn binary_filters_are_not_pushed_down() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("body", DataType::Binary, false),
            ],
            vec!["id".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();

        let filter = col("body").eq(Expr::Literal(
            ScalarValue::Binary(Some(vec![0xAB, 0xCD])),
            None,
        ));

        assert!(!QueryPredicate::supports_filter(&filter, &model));
        let pred = QueryPredicate::from_filters(&[filter], &model);
        assert!(pred.constraints.is_empty());
    }

    /// Binary columns carry no KV field kind, so they can never participate in
    /// KV-side aggregate pushdown.
    #[test]
    fn binary_has_no_kv_aggregate_field_kind() {
        assert!(kv_field_kind(ColumnKind::Binary).is_none());
    }

    /// The archived read path decodes stored Binary values back into cells of
    /// their exact lengths, including empty payloads.
    #[test]
    fn binary_cells_decode_from_archived_non_pk_values() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::UInt64, false),
                TableColumnConfig::new("body", DataType::Binary, false),
            ],
            vec!["id".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let body_idx = *model.columns_by_name.get("body").expect("body column");

        let bodies: Vec<Vec<u8>> = vec![vec![], vec![0xAB], vec![0xCD; 300]];
        for body in bodies {
            let row = KvRow {
                values: vec![CellValue::UInt64(1), CellValue::Binary(body.clone())],
            };
            let encoded = encode_base_row_value(&row, &model).expect("encode row");
            let stored = decode_stored_row(&encoded).expect("decode stored row");
            let cell = cell_value_from_archived_non_pk(
                &model.columns[body_idx],
                stored.values[body_idx].as_ref(),
            )
            .expect("decode archived binary")
            .expect("value is not null");
            assert!(
                matches!(&cell, CellValue::Binary(v) if *v == body),
                "wrong cell for {}-byte body: {cell:?}",
                body.len()
            );
        }
    }

    #[test]
    fn f64_ordered_encoding_preserves_order() {
        let values = [
            f64::NEG_INFINITY,
            f64::MIN,
            -1000.0,
            -1.0,
            -0.001,
            0.0,
            0.001,
            1.0,
            1000.0,
            f64::MAX,
            f64::INFINITY,
        ];
        let encoded: Vec<[u8; 8]> = values.iter().map(|v| encode_f64_ordered(*v)).collect();
        for i in 0..encoded.len() - 1 {
            assert!(
                encoded[i] < encoded[i + 1],
                "encode_f64_ordered({}) >= encode_f64_ordered({})",
                values[i],
                values[i + 1]
            );
        }
    }

    #[test]
    fn f64_ordered_encoding_round_trip() {
        let values = [
            f64::MIN,
            -42.5,
            -0.0,
            0.0,
            3.125,
            f64::MAX,
            f64::INFINITY,
            f64::NEG_INFINITY,
        ];
        for v in values {
            let encoded = encode_f64_ordered(v);
            let decoded = decode_f64_ordered(encoded);
            assert!(
                v.to_bits() == decoded.to_bits(),
                "round-trip failed for {v}: got {decoded}"
            );
        }
    }

    fn mixed_model() -> (TableModel, Vec<ResolvedIndexSpec>) {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("label", DataType::Utf8, false),
                TableColumnConfig::new("score", DataType::Float64, false),
                TableColumnConfig::new("active", DataType::Boolean, false),
            ],
            vec!["id".to_string()],
            vec![
                IndexSpec::new(
                    "active_score",
                    vec!["active".to_string(), "score".to_string()],
                )
                .expect("valid"),
                IndexSpec::new("label_idx", vec!["label".to_string()]).expect("valid"),
            ],
        )
        .expect("valid config");
        let model = TableModel::from_config(&config).expect("model");
        let specs = model
            .resolve_index_specs(&config.index_specs)
            .expect("specs");
        (model, specs)
    }

    #[test]
    fn secondary_index_key_round_trip_with_float64_and_boolean() {
        let (model, specs) = mixed_model();
        let row = KvRow {
            values: vec![
                CellValue::Int64(100),
                CellValue::Utf8("hello".to_string()),
                CellValue::Float64(3.125),
                CellValue::Boolean(true),
            ],
        };
        let key = encode_secondary_index_key(model.table_prefix, &specs[0], &model, &row)
            .expect("encode");
        let decoded = decode_secondary_index_key(model.table_prefix, &specs[0], &model, &key)
            .expect("decode");
        let active_idx = *model.columns_by_name.get("active").unwrap();
        let score_idx = *model.columns_by_name.get("score").unwrap();
        assert!(matches!(
            decoded.values.get(&active_idx),
            Some(CellValue::Boolean(true))
        ));
        assert!(
            matches!(decoded.values.get(&score_idx), Some(CellValue::Float64(v)) if (*v - 3.125).abs() < f64::EPSILON)
        );
        assert!(matches!(
            &decoded.primary_key_values[0],
            CellValue::Int64(100)
        ));
    }

    #[test]
    fn base_row_round_trip_with_float64_and_boolean() {
        let (model, _specs) = mixed_model();
        let row = KvRow {
            values: vec![
                CellValue::Int64(42),
                CellValue::Utf8("world".to_string()),
                CellValue::Float64(-99.5),
                CellValue::Boolean(false),
            ],
        };
        let encoded = encode_base_row_value(&row, &model).expect("encode");
        let decoded =
            decode_base_row(vec![CellValue::Int64(42)], &encoded, &model).expect("decode");
        assert!(matches!(&decoded.values[0], CellValue::Int64(42)));
        assert!(matches!(&decoded.values[1], CellValue::Utf8(v) if v == "world"));
        assert!(
            matches!(&decoded.values[2], CellValue::Float64(v) if (*v - (-99.5)).abs() < f64::EPSILON)
        );
        assert!(matches!(&decoded.values[3], CellValue::Boolean(false)));
    }

    #[test]
    fn predicate_bool_eq_matches() {
        let (model, _specs) = mixed_model();
        let active_idx = *model.columns_by_name.get("active").unwrap();
        let mut pred = QueryPredicate::default();
        pred.constraints
            .insert(active_idx, PredicateConstraint::BoolEq(true));
        let row_true = KvRow {
            values: vec![
                CellValue::Int64(1),
                CellValue::Utf8("a".to_string()),
                CellValue::Float64(1.0),
                CellValue::Boolean(true),
            ],
        };
        let row_false = KvRow {
            values: vec![
                CellValue::Int64(2),
                CellValue::Utf8("b".to_string()),
                CellValue::Float64(2.0),
                CellValue::Boolean(false),
            ],
        };
        assert!(pred.matches_row(&row_true));
        assert!(!pred.matches_row(&row_false));
    }

    #[test]
    fn predicate_float_range_matches() {
        let (model, _specs) = mixed_model();
        let score_idx = *model.columns_by_name.get("score").unwrap();
        let mut pred = QueryPredicate::default();
        pred.constraints.insert(
            score_idx,
            PredicateConstraint::FloatRange {
                min: Some((2.0, true)),
                max: Some((5.0, false)),
            },
        );
        let make_row = |score: f64| KvRow {
            values: vec![
                CellValue::Int64(1),
                CellValue::Utf8("a".to_string()),
                CellValue::Float64(score),
                CellValue::Boolean(true),
            ],
        };
        assert!(!pred.matches_row(&make_row(1.99)));
        assert!(pred.matches_row(&make_row(2.0)));
        assert!(pred.matches_row(&make_row(3.5)));
        assert!(pred.matches_row(&make_row(4.99)));
        assert!(!pred.matches_row(&make_row(5.0)));
        assert!(!pred.matches_row(&make_row(5.01)));
    }

    #[test]
    fn index_plan_with_boolean_prefix() {
        let (model, specs) = mixed_model();
        let active_idx = *model.columns_by_name.get("active").unwrap();
        let mut pred = QueryPredicate::default();
        pred.constraints
            .insert(active_idx, PredicateConstraint::BoolEq(true));
        let access_plan = ScanAccessPlan::new(&model, &Some(vec![]), &pred);
        let plan = pred
            .choose_index_plan(&model, &specs, &access_plan, exoware_sdk::keys::MAX_KEY_LEN)
            .expect("should find index");
        assert_eq!(plan.spec_idx, 0);
        assert_eq!(plan.constrained_prefix_len, 1);
    }

    #[test]
    fn float_constraint_contradiction() {
        let mut lo: Option<(f64, bool)> = None;
        let mut hi: Option<(f64, bool)> = None;
        let mut contradiction = false;
        apply_float_constraint(&mut lo, &mut hi, Operator::Gt, 10.0, &mut contradiction);
        assert!(!contradiction);
        apply_float_constraint(&mut lo, &mut hi, Operator::Lt, 5.0, &mut contradiction);
        assert!(contradiction);
    }

    #[test]
    fn float_constraint_eq_then_range_contradicts() {
        let mut lo: Option<(f64, bool)> = None;
        let mut hi: Option<(f64, bool)> = None;
        let mut contradiction = false;
        apply_float_constraint(&mut lo, &mut hi, Operator::Eq, 5.0, &mut contradiction);
        assert!(!contradiction);
        apply_float_constraint(&mut lo, &mut hi, Operator::Gt, 5.0, &mut contradiction);
        assert!(contradiction);
    }

    #[test]
    fn null_predicate_merges_are_order_independent() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("label", DataType::Utf8, true),
            ],
            vec!["id".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let label_idx = *model.columns_by_name.get("label").unwrap();
        let eq_foo = col("label").eq(Expr::Literal(
            ScalarValue::Utf8(Some("foo".to_string())),
            None,
        ));
        let is_null = col("label").is_null();
        let is_not_null = col("label").is_not_null();
        let row_foo = KvRow {
            values: vec![CellValue::Int64(1), CellValue::Utf8("foo".to_string())],
        };

        // (label = 'foo') AND (label IS NOT NULL): IS NOT NULL is implied, so the
        // predicate must reduce to StringEq('foo') in either order.
        for filters in [[&eq_foo, &is_not_null], [&is_not_null, &eq_foo]] {
            let owned: Vec<Expr> = filters.iter().map(|e| (*e).clone()).collect();
            let pred = QueryPredicate::from_filters(&owned, &model);
            assert!(!pred.contradiction);
            assert!(matches!(
                pred.constraints.get(&label_idx),
                Some(PredicateConstraint::StringEq(s)) if s == "foo"
            ));
            assert!(pred.matches_row(&row_foo));
        }

        // (label = 'foo') AND (label IS NULL): must contradict in either order.
        for filters in [[&eq_foo, &is_null], [&is_null, &eq_foo]] {
            let owned: Vec<Expr> = filters.iter().map(|e| (*e).clone()).collect();
            assert!(QueryPredicate::from_filters(&owned, &model).contradiction);
        }
    }

    #[test]
    fn non_nullable_null_predicates_simplify() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("label", DataType::Utf8, true),
            ],
            vec!["id".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();

        let is_null = col("id").is_null();
        assert!(QueryPredicate::supports_filter(&is_null, &model));
        assert!(QueryPredicate::from_filters(&[is_null], &model).contradiction);

        let is_not_null = col("id").is_not_null();
        assert!(QueryPredicate::supports_filter(&is_not_null, &model));
        let pred = QueryPredicate::from_filters(&[is_not_null], &model);
        assert!(!pred.contradiction);
        assert!(pred.constraints.is_empty());
    }

    #[test]
    fn null_literal_comparisons_are_contradictions() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("label", DataType::Utf8, true),
            ],
            vec!["id".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();

        for filter in [
            col("label").eq(Expr::Literal(ScalarValue::Utf8(None), None)),
            col("id").gt(Expr::Literal(ScalarValue::Int64(None), None)),
        ] {
            assert!(QueryPredicate::supports_filter(&filter, &model));
            assert!(QueryPredicate::from_filters(&[filter], &model).contradiction);
        }
    }

    #[test]
    fn in_predicate_merges_with_comparisons_order_independent() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("label", DataType::Utf8, true),
                TableColumnConfig::new("score", DataType::Int64, true),
                TableColumnConfig::new("version", DataType::UInt64, true),
                TableColumnConfig::new("hash", DataType::FixedSizeBinary(2), true),
            ],
            vec!["id".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let label_idx = *model.columns_by_name.get("label").unwrap();
        let score_idx = *model.columns_by_name.get("score").unwrap();
        let version_idx = *model.columns_by_name.get("version").unwrap();
        let hash_idx = *model.columns_by_name.get("hash").unwrap();

        let label_in = in_list(
            col("label"),
            vec![
                Expr::Literal(ScalarValue::Utf8(Some("foo".to_string())), None),
                Expr::Literal(ScalarValue::Utf8(Some("bar".to_string())), None),
            ],
            false,
        );
        let label_eq = col("label").eq(Expr::Literal(
            ScalarValue::Utf8(Some("foo".to_string())),
            None,
        ));
        for filters in [[&label_in, &label_eq], [&label_eq, &label_in]] {
            let owned: Vec<Expr> = filters.iter().map(|e| (*e).clone()).collect();
            let pred = QueryPredicate::from_filters(&owned, &model);
            assert!(!pred.contradiction);
            assert!(matches!(
                pred.constraints.get(&label_idx),
                Some(PredicateConstraint::StringEq(v)) if v == "foo"
            ));
        }

        let label_miss = col("label").eq(Expr::Literal(
            ScalarValue::Utf8(Some("baz".to_string())),
            None,
        ));
        for filters in [[&label_in, &label_miss], [&label_miss, &label_in]] {
            let owned: Vec<Expr> = filters.iter().map(|e| (*e).clone()).collect();
            assert!(QueryPredicate::from_filters(&owned, &model).contradiction);
        }

        let score_in = in_list(
            col("score"),
            vec![
                Expr::Literal(ScalarValue::Int64(Some(1)), None),
                Expr::Literal(ScalarValue::Int64(Some(2)), None),
                Expr::Literal(ScalarValue::Int64(Some(3)), None),
            ],
            false,
        );
        let score_gt = col("score").gt(Expr::Literal(ScalarValue::Int64(Some(1)), None));
        for filters in [[&score_in, &score_gt], [&score_gt, &score_in]] {
            let owned: Vec<Expr> = filters.iter().map(|e| (*e).clone()).collect();
            let pred = QueryPredicate::from_filters(&owned, &model);
            assert!(!pred.contradiction);
            assert!(matches!(
                pred.constraints.get(&score_idx),
                Some(PredicateConstraint::IntIn(v)) if v == &vec![2, 3]
            ));
        }

        let version_in = in_list(
            col("version"),
            vec![
                Expr::Literal(ScalarValue::UInt64(Some(1)), None),
                Expr::Literal(ScalarValue::UInt64(Some(2)), None),
                Expr::Literal(ScalarValue::UInt64(Some(3)), None),
            ],
            false,
        );
        let version_lt = col("version").lt(Expr::Literal(ScalarValue::UInt64(Some(3)), None));
        for filters in [[&version_in, &version_lt], [&version_lt, &version_in]] {
            let owned: Vec<Expr> = filters.iter().map(|e| (*e).clone()).collect();
            let pred = QueryPredicate::from_filters(&owned, &model);
            assert!(!pred.contradiction);
            assert!(matches!(
                pred.constraints.get(&version_idx),
                Some(PredicateConstraint::UInt64In(v)) if v == &vec![1, 2]
            ));
        }

        let hash_in = in_list(
            col("hash"),
            vec![
                Expr::Literal(
                    ScalarValue::FixedSizeBinary(2, Some(vec![0xAA, 0xAA])),
                    None,
                ),
                Expr::Literal(
                    ScalarValue::FixedSizeBinary(2, Some(vec![0xBB, 0xBB])),
                    None,
                ),
            ],
            false,
        );
        let hash_eq = col("hash").eq(Expr::Literal(
            ScalarValue::FixedSizeBinary(2, Some(vec![0xAA, 0xAA])),
            None,
        ));
        for filters in [[&hash_in, &hash_eq], [&hash_eq, &hash_in]] {
            let owned: Vec<Expr> = filters.iter().map(|e| (*e).clone()).collect();
            let pred = QueryPredicate::from_filters(&owned, &model);
            assert!(!pred.contradiction);
            assert!(matches!(
                pred.constraints.get(&hash_idx),
                Some(PredicateConstraint::FixedSizeBinaryEq(v)) if v == &vec![0xAA, 0xAA]
            ));
        }
    }

    /// Two IN lists on one column keep only their shared values.
    #[test]
    fn in_lists_on_one_column_intersect() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("label", DataType::Utf8, true),
                TableColumnConfig::new("score", DataType::Int64, true),
                TableColumnConfig::new("version", DataType::UInt64, true),
                TableColumnConfig::new("hash", DataType::FixedSizeBinary(2), true),
            ],
            vec!["id".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let idx = |name: &str| *model.columns_by_name.get(name).unwrap();
        let list = |name: &str, values: Vec<ScalarValue>| {
            in_list(
                col(name),
                values.into_iter().map(|v| Expr::Literal(v, None)).collect(),
                false,
            )
        };
        let s = |v: &str| ScalarValue::Utf8(Some(v.to_string()));
        let i = |v: i64| ScalarValue::Int64(Some(v));
        let u = |v: u64| ScalarValue::UInt64(Some(v));
        let b = |v: [u8; 2]| ScalarValue::FixedSizeBinary(2, Some(v.to_vec()));

        // The lists are unsorted and repeat values. The result is stored sorted and distinct.
        let cases = [
            (
                "label",
                list("label", vec![s("d"), s("b"), s("a"), s("b")]),
                list("label", vec![s("c"), s("b"), s("d"), s("d")]),
                PredicateConstraint::StringIn(vec!["b".into(), "d".into()]),
            ),
            (
                "score",
                list("score", vec![i(9), i(-1), i(3), i(3)]),
                list("score", vec![i(3), i(7), i(-1), i(-1)]),
                PredicateConstraint::IntIn(vec![-1, 3]),
            ),
            (
                "version",
                list("version", vec![u(u64::MAX), u(2), u(5), u(2)]),
                list("version", vec![u(5), u(1), u(u64::MAX), u(5)]),
                PredicateConstraint::UInt64In(vec![5, u64::MAX]),
            ),
            (
                "hash",
                list("hash", vec![b([9, 9]), b([0, 1]), b([1, 0]), b([0, 1])]),
                list("hash", vec![b([1, 0]), b([2, 2]), b([0, 1]), b([1, 0])]),
                PredicateConstraint::FixedSizeBinaryIn(vec![vec![0, 1], vec![1, 0]]),
            ),
        ];
        for (column, left, right, expected) in &cases {
            for filters in [[left.clone(), right.clone()], [right.clone(), left.clone()]] {
                let pred = QueryPredicate::from_filters(&filters, &model);
                assert!(!pred.contradiction);
                // `PredicateConstraint` has no `PartialEq`, so compare the debug output.
                assert_eq!(
                    format!("{:?}", pred.constraints.get(&idx(column))),
                    format!("{:?}", Some(expected))
                );
            }
        }

        // One shared value becomes a single-value constraint. No shared value matches no rows.
        let pred = QueryPredicate::from_filters(
            &[
                list("label", vec![s("a"), s("b")]),
                list("label", vec![s("b"), s("c")]),
            ],
            &model,
        );
        assert!(matches!(
            pred.constraints.get(&idx("label")),
            Some(PredicateConstraint::StringEq(v)) if v == "b"
        ));
        let pred = QueryPredicate::from_filters(
            &[
                list("score", vec![i(1), i(2)]),
                list("score", vec![i(3), i(4)]),
            ],
            &model,
        );
        assert!(pred.contradiction);
    }

    #[test]
    fn empty_and_null_in_lists_are_exact() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("label", DataType::Utf8, true),
                TableColumnConfig::new("score", DataType::Float64, true),
                TableColumnConfig::new("version", DataType::UInt64, true),
                TableColumnConfig::new("hash", DataType::FixedSizeBinary(2), true),
            ],
            vec!["id".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let id_idx = *model.columns_by_name.get("id").unwrap();

        for filter in [
            in_list(col("id"), vec![], false),
            in_list(
                col("id"),
                vec![Expr::Literal(ScalarValue::Int64(None), None)],
                false,
            ),
            in_list(
                col("label"),
                vec![Expr::Literal(ScalarValue::Utf8(None), None)],
                false,
            ),
            in_list(
                col("score"),
                vec![Expr::Literal(ScalarValue::Float64(None), None)],
                false,
            ),
            in_list(
                col("version"),
                vec![Expr::Literal(ScalarValue::UInt64(None), None)],
                false,
            ),
            in_list(
                col("hash"),
                vec![Expr::Literal(ScalarValue::FixedSizeBinary(2, None), None)],
                false,
            ),
        ] {
            assert!(QueryPredicate::supports_filter(&filter, &model));
            assert!(QueryPredicate::from_filters(&[filter], &model).contradiction);
        }

        let filter = in_list(
            col("id"),
            vec![
                Expr::Literal(ScalarValue::Int64(Some(7)), None),
                Expr::Literal(ScalarValue::Int64(None), None),
            ],
            false,
        );
        assert!(QueryPredicate::supports_filter(&filter, &model));
        let pred = QueryPredicate::from_filters(&[filter], &model);
        assert!(!pred.contradiction);
        assert!(matches!(
            pred.constraints.get(&id_idx),
            Some(PredicateConstraint::IntRange {
                min: Some(7),
                max: Some(7)
            })
        ));
    }

    #[test]
    fn table_config_accepts_date32_column() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("created", DataType::Date32, false),
            ],
            vec!["id".to_string()],
            vec![],
        )
        .expect("Date32 column should be accepted");
        assert_eq!(config.columns.len(), 2);
    }

    #[test]
    fn table_config_accepts_timestamp_column() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new(
                    "ts",
                    DataType::Timestamp(TimeUnit::Microsecond, None),
                    false,
                ),
            ],
            vec!["id".to_string()],
            vec![],
        )
        .expect("Timestamp column should be accepted");
        let schema = config.to_schema();
        assert!(matches!(
            schema.field(1).data_type(),
            DataType::Timestamp(TimeUnit::Microsecond, _)
        ));
    }

    #[test]
    fn table_config_normalizes_timestamp_to_microsecond() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new(
                    "ts",
                    DataType::Timestamp(TimeUnit::Nanosecond, None),
                    false,
                ),
            ],
            vec!["id".to_string()],
            vec![],
        )
        .expect("Nanosecond timestamp should be accepted");
        let schema = config.to_schema();
        assert!(matches!(
            schema.field(1).data_type(),
            DataType::Timestamp(TimeUnit::Microsecond, _)
        ));
    }

    #[test]
    fn table_config_accepts_decimal128_column() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("price", DataType::Decimal128(10, 2), false),
            ],
            vec!["id".to_string()],
            vec![],
        )
        .expect("Decimal128 column should be accepted");
        assert_eq!(config.columns.len(), 2);
    }

    #[test]
    fn table_config_accepts_list_column() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new(
                    "tags",
                    DataType::List(Arc::new(Field::new("item", DataType::Utf8, false))),
                    false,
                ),
            ],
            vec!["id".to_string()],
            vec![],
        )
        .expect("List<Utf8> column should be accepted");
        assert_eq!(config.columns.len(), 2);
    }

    #[test]
    fn list_column_rejected_in_index() {
        let result = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new(
                    "tags",
                    DataType::List(Arc::new(Field::new("item", DataType::Utf8, false))),
                    false,
                ),
            ],
            vec!["id".to_string()],
            vec![IndexSpec::new("tags_idx", vec!["tags".to_string()]).unwrap()],
        );
        assert!(
            result.is_err() || {
                let config = result.unwrap();
                let model = TableModel::from_config(&config).unwrap();
                model.resolve_index_specs(&config.index_specs).is_err()
            }
        );
    }

    #[test]
    fn i32_ordered_encoding_round_trip() {
        let values = [i32::MIN, -1000, -1, 0, 1, 1000, i32::MAX];
        for v in values {
            assert_eq!(decode_i32_ordered(encode_i32_ordered(v)), v);
        }
        let encoded: Vec<[u8; 4]> = values.iter().map(|v| encode_i32_ordered(*v)).collect();
        for i in 0..encoded.len() - 1 {
            assert!(encoded[i] < encoded[i + 1]);
        }
    }

    #[test]
    fn i128_ordered_encoding_round_trip() {
        let values = [i128::MIN, -1, 0, 1, 1234567890123456789, i128::MAX];
        for v in values {
            assert_eq!(decode_i128_ordered(encode_i128_ordered(v)), v);
        }
        let encoded: Vec<[u8; 16]> = values.iter().map(|v| encode_i128_ordered(*v)).collect();
        for i in 0..encoded.len() - 1 {
            assert!(encoded[i] < encoded[i + 1]);
        }
    }

    fn extended_model() -> (TableModel, Vec<ResolvedIndexSpec>) {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("created", DataType::Date32, false),
                TableColumnConfig::new(
                    "ts",
                    DataType::Timestamp(TimeUnit::Microsecond, None),
                    false,
                ),
                TableColumnConfig::new("price", DataType::Decimal128(10, 2), false),
                TableColumnConfig::new("label", DataType::Utf8, false),
            ],
            vec!["id".to_string()],
            vec![
                IndexSpec::new(
                    "date_label",
                    vec!["created".to_string(), "label".to_string()],
                )
                .expect("valid"),
                IndexSpec::new("price_idx", vec!["price".to_string()]).expect("valid"),
            ],
        )
        .expect("valid config");
        let model = TableModel::from_config(&config).expect("model");
        let specs = model
            .resolve_index_specs(&config.index_specs)
            .expect("specs");
        (model, specs)
    }

    #[test]
    fn secondary_index_key_round_trip_date32_and_decimal128() {
        let (model, specs) = extended_model();
        let row = KvRow {
            values: vec![
                CellValue::Int64(42),
                CellValue::Date32(19000),
                CellValue::Timestamp(1_700_000_000_000_000),
                CellValue::Decimal128(123456),
                CellValue::Utf8("hello".to_string()),
            ],
        };
        let key = encode_secondary_index_key(model.table_prefix, &specs[0], &model, &row)
            .expect("encode");
        let decoded = decode_secondary_index_key(model.table_prefix, &specs[0], &model, &key)
            .expect("decode");
        let created_idx = *model.columns_by_name.get("created").unwrap();
        let label_idx = *model.columns_by_name.get("label").unwrap();
        assert!(matches!(
            decoded.values.get(&created_idx),
            Some(CellValue::Date32(19000))
        ));
        assert!(matches!(
            decoded.values.get(&label_idx),
            Some(CellValue::Utf8(v)) if v == "hello"
        ));
        assert!(matches!(
            &decoded.primary_key_values[0],
            CellValue::Int64(42)
        ));

        let key2 = encode_secondary_index_key(model.table_prefix, &specs[1], &model, &row)
            .expect("encode");
        let decoded2 = decode_secondary_index_key(model.table_prefix, &specs[1], &model, &key2)
            .expect("decode");
        let price_idx = *model.columns_by_name.get("price").unwrap();
        assert!(matches!(
            decoded2.values.get(&price_idx),
            Some(CellValue::Decimal128(123456))
        ));
        assert!(matches!(
            &decoded2.primary_key_values[0],
            CellValue::Int64(42)
        ));
    }

    #[test]
    fn base_row_round_trip_with_date32_timestamp_decimal128() {
        let (model, _specs) = extended_model();
        let row = KvRow {
            values: vec![
                CellValue::Int64(7),
                CellValue::Date32(19500),
                CellValue::Timestamp(1_700_000_000_000_000),
                CellValue::Decimal128(-9876543),
                CellValue::Utf8("world".to_string()),
            ],
        };
        let encoded = encode_base_row_value(&row, &model).expect("encode");
        let decoded = decode_base_row(vec![CellValue::Int64(7)], &encoded, &model).expect("decode");
        assert!(matches!(&decoded.values[0], CellValue::Int64(7)));
        assert!(matches!(&decoded.values[1], CellValue::Date32(19500)));
        assert!(matches!(
            &decoded.values[2],
            CellValue::Timestamp(1_700_000_000_000_000)
        ));
        assert!(matches!(
            &decoded.values[3],
            CellValue::Decimal128(-9876543)
        ));
        assert!(matches!(&decoded.values[4], CellValue::Utf8(v) if v == "world"));
    }

    #[test]
    fn base_row_round_trip_with_list() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new(
                    "tags",
                    DataType::List(Arc::new(Field::new("item", DataType::Utf8, false))),
                    false,
                ),
                TableColumnConfig::new(
                    "scores",
                    DataType::List(Arc::new(Field::new("item", DataType::Int64, false))),
                    false,
                ),
            ],
            vec!["id".to_string()],
            vec![],
        )
        .expect("valid");
        let model = TableModel::from_config(&config).expect("model");
        let row = KvRow {
            values: vec![
                CellValue::Int64(1),
                CellValue::List(vec![
                    CellValue::Utf8("a".to_string()),
                    CellValue::Utf8("b".to_string()),
                ]),
                CellValue::List(vec![CellValue::Int64(10), CellValue::Int64(20)]),
            ],
        };
        let encoded = encode_base_row_value(&row, &model).expect("encode");
        let decoded = decode_base_row(vec![CellValue::Int64(1)], &encoded, &model).expect("decode");
        assert!(matches!(&decoded.values[0], CellValue::Int64(1)));
        match &decoded.values[1] {
            CellValue::List(items) => {
                assert_eq!(items.len(), 2);
                assert!(matches!(&items[0], CellValue::Utf8(v) if v == "a"));
                assert!(matches!(&items[1], CellValue::Utf8(v) if v == "b"));
            }
            _ => panic!("expected List"),
        }
        match &decoded.values[2] {
            CellValue::List(items) => {
                assert_eq!(items.len(), 2);
                assert!(matches!(&items[0], CellValue::Int64(10)));
                assert!(matches!(&items[1], CellValue::Int64(20)));
            }
            _ => panic!("expected List"),
        }
    }

    #[test]
    fn decimal128_constraint_range() {
        let mut min: Option<i128> = None;
        let mut max: Option<i128> = None;
        let mut contradiction = false;
        apply_integral_constraint(&mut min, &mut max, Operator::GtEq, 100, &mut contradiction);
        assert!(!contradiction);
        apply_integral_constraint(&mut min, &mut max, Operator::LtEq, 200, &mut contradiction);
        assert!(!contradiction);
        assert_eq!(min, Some(100));
        assert_eq!(max, Some(200));
        assert!(in_bounds(150, min, max));
        assert!(!in_bounds(99, min, max));
        assert!(!in_bounds(201, min, max));
    }

    #[test]
    fn date32_index_bound_clamps_on_i64_overflow() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("created", DataType::Date32, false),
            ],
            vec!["id".to_string()],
            vec![IndexSpec::new("created_idx", vec!["created".to_string()]).unwrap()],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let specs = model.resolve_index_specs(&config.index_specs).unwrap();

        let created_idx = *model.columns_by_name.get("created").unwrap();
        let mut pred = QueryPredicate::default();
        pred.constraints.insert(
            created_idx,
            PredicateConstraint::IntRange {
                min: Some(i32::MAX as i64 + 1),
                max: None,
            },
        );

        let start = pred
            .encode_index_bound_key(&model, &specs[0], 1, false)
            .unwrap();
        let end = pred
            .encode_index_bound_key(&model, &specs[0], 1, true)
            .unwrap();

        assert!(
            start <= end,
            "lower bound must not exceed upper bound (was wrapping via as i32)"
        );

        let lower_payload = specs[0].prefix.strip(&start).unwrap();
        let encoded_lower: [u8; 4] = lower_payload[..4].try_into().unwrap();
        let decoded_lower = decode_i32_ordered(encoded_lower);
        assert_eq!(
            decoded_lower,
            i32::MAX,
            "out-of-range i64 must clamp to i32::MAX, not wrap"
        );
    }

    #[test]
    fn overlong_utf8_index_prefix_errors_instead_of_panicking() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("s", DataType::Utf8, false),
                TableColumnConfig::new("b", DataType::FixedSizeBinary(16), false),
                TableColumnConfig::new("pk", DataType::Int64, false),
            ],
            vec!["pk".to_string()],
            vec![IndexSpec::new("s_b", vec!["s".to_string(), "b".to_string()]).unwrap()],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let specs = model.resolve_index_specs(&config.index_specs).unwrap();

        // A ~245-char equality on the leading Utf8 index column advances the
        // encoder offset past the reserved slot for the FixedSizeBinary column.
        // This exact scenario panicked at predicate.rs:1502 before the fix; it
        // must now return Err for BOTH bounds instead of indexing out of range.
        let s_idx = *model.columns_by_name.get("s").unwrap();
        let mut pred = QueryPredicate::default();
        pred.constraints
            .insert(s_idx, PredicateConstraint::StringEq("a".repeat(245)));
        assert!(pred
            .encode_index_bound_key(&model, &specs[0], 1, true)
            .is_err());
        assert!(pred
            .encode_index_bound_key(&model, &specs[0], 1, false)
            .is_err());
    }

    #[test]
    fn overlong_utf8_index_prefix_with_fixed_pk_errors() {
        // A FixedSizeBinary column is an accepted primary key at the schema
        // layer, so this exercises the primary-key `_` arm fill: an overlong
        // Utf8 leading index column pushes the offset past the reserved PK slot.
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("s", DataType::Utf8, false),
                TableColumnConfig::new("pk", DataType::FixedSizeBinary(16), false),
            ],
            vec!["pk".to_string()],
            vec![IndexSpec::new("s_idx", vec!["s".to_string()]).unwrap()],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let specs = model.resolve_index_specs(&config.index_specs).unwrap();

        let s_idx = *model.columns_by_name.get("s").unwrap();
        let mut pred = QueryPredicate::default();
        pred.constraints
            .insert(s_idx, PredicateConstraint::StringEq("a".repeat(245)));
        assert!(pred
            .encode_index_bound_key(&model, &specs[0], 1, true)
            .is_err());
    }

    #[test]
    fn short_utf8_index_prefix_still_produces_valid_bounds() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("s", DataType::Utf8, false),
                TableColumnConfig::new("b", DataType::FixedSizeBinary(16), false),
                TableColumnConfig::new("pk", DataType::Int64, false),
            ],
            vec!["pk".to_string()],
            vec![IndexSpec::new("s_b", vec!["s".to_string(), "b".to_string()]).unwrap()],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let specs = model.resolve_index_specs(&config.index_specs).unwrap();

        // A normal short constraint must still produce valid bounds: proves the
        // fill-capacity fix did not break the happy path.
        let s_idx = *model.columns_by_name.get("s").unwrap();
        let mut pred = QueryPredicate::default();
        pred.constraints
            .insert(s_idx, PredicateConstraint::StringEq("hello".to_string()));
        let start = pred
            .encode_index_bound_key(&model, &specs[0], 1, false)
            .expect("lower bound should encode");
        let end = pred
            .encode_index_bound_key(&model, &specs[0], 1, true)
            .expect("upper bound should encode");
        assert!(start <= end, "lower bound must not exceed upper bound");
    }

    // Index-bound keys must bracket every row the constraints admit. These
    // three pin the cases the old pre-sized-buffer encoder got wrong: a lower
    // bound zero-padded past a short string (excluded the row sitting exactly
    // on the bound), a string equality wider than the 16-byte schema estimate
    // (overflowed the buffer, silently discarding the index), and a
    // variable-width Utf8 primary key (zero-padded past an empty string).
    #[test]
    fn index_lower_bound_includes_boundary_row() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("s", DataType::Utf8, false),
                TableColumnConfig::new("id", DataType::Int64, false),
            ],
            vec!["id".to_string()],
            vec![IndexSpec::new("s_idx", vec!["s".to_string()]).unwrap()],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let specs = model.resolve_index_specs(&config.index_specs).unwrap();

        // Query shape: WHERE s = 'a' AND id >= 5.
        let s_idx = *model.columns_by_name.get("s").unwrap();
        let id_idx = *model.columns_by_name.get("id").unwrap();
        let mut pred = QueryPredicate::default();
        pred.constraints
            .insert(s_idx, PredicateConstraint::StringEq("a".to_string()));
        pred.constraints.insert(
            id_idx,
            PredicateConstraint::IntRange {
                min: Some(5),
                max: None,
            },
        );
        let start = pred
            .encode_index_bound_key(&model, &specs[0], 1, false)
            .expect("lower bound");
        let end = pred
            .encode_index_bound_key(&model, &specs[0], 1, true)
            .expect("upper bound");

        // Index row for exactly (s = 'a', id = 5), as encode_secondary_index_key
        // lays it out: escaped string + terminator, then ordered pk bytes.
        let mut payload = Vec::new();
        payload.extend_from_slice(&encode_string_variable("a").unwrap());
        payload.extend_from_slice(&encode_i64_ordered(5));
        let row_key = specs[0].prefix.encode(&payload).unwrap();

        assert!(start <= end);
        assert!(
            row_key >= start && row_key <= end,
            "boundary row must fall inside the index range"
        );
    }

    #[test]
    fn long_utf8_equality_produces_usable_index_bounds() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("s", DataType::Utf8, false),
                TableColumnConfig::new("id", DataType::Int64, false),
            ],
            vec!["id".to_string()],
            vec![IndexSpec::new("s_idx", vec!["s".to_string()]).unwrap()],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let specs = model.resolve_index_specs(&config.index_specs).unwrap();

        // Longer than the 16-byte Utf8 width estimate but well within
        // MAX_KEY_LEN; the old fixed-size buffer rejected this and the planner
        // silently fell back to a full scan.
        let needle = "a".repeat(30);
        let s_idx = *model.columns_by_name.get("s").unwrap();
        let mut pred = QueryPredicate::default();
        pred.constraints
            .insert(s_idx, PredicateConstraint::StringEq(needle.clone()));
        let start = pred
            .encode_index_bound_key(&model, &specs[0], 1, false)
            .expect("lower bound");
        let end = pred
            .encode_index_bound_key(&model, &specs[0], 1, true)
            .expect("upper bound");

        let mut payload = Vec::new();
        payload.extend_from_slice(&encode_string_variable(&needle).unwrap());
        payload.extend_from_slice(&encode_i64_ordered(7));
        let row_key = specs[0].prefix.encode(&payload).unwrap();

        assert!(start <= end);
        assert!(row_key >= start && row_key <= end);
    }

    #[test]
    fn index_lower_bound_includes_empty_utf8_pk_row() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("a", DataType::Int64, false),
                TableColumnConfig::new("k", DataType::Utf8, false),
            ],
            vec!["k".to_string()],
            vec![IndexSpec::new("a_idx", vec!["a".to_string()]).unwrap()],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let specs = model.resolve_index_specs(&config.index_specs).unwrap();

        // Query shape: WHERE a = 5; the row's Utf8 pk is the empty string, so
        // its index key ends in a bare terminator byte.
        let a_idx = *model.columns_by_name.get("a").unwrap();
        let mut pred = QueryPredicate::default();
        pred.constraints.insert(
            a_idx,
            PredicateConstraint::IntRange {
                min: Some(5),
                max: Some(5),
            },
        );
        let start = pred
            .encode_index_bound_key(&model, &specs[0], 1, false)
            .expect("lower bound");
        let end = pred
            .encode_index_bound_key(&model, &specs[0], 1, true)
            .expect("upper bound");

        let mut payload = Vec::new();
        payload.extend_from_slice(&encode_i64_ordered(5));
        payload.extend_from_slice(&encode_string_variable("").unwrap());
        let row_key = specs[0].prefix.encode(&payload).unwrap();

        assert!(start <= end);
        assert!(row_key >= start && row_key <= end);
    }

    #[test]
    fn zorder_index_range_includes_short_utf8_pk_rows() {
        // Regression: the z-order lower bound zero-padded the variable-width
        // Utf8 pk suffix to its reserved key width (16). A stored entry whose
        // pk encodes below that padding (the empty string encodes to a lone
        // terminator byte) sorted below the bound and was missed.
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("name", DataType::Utf8, false),
                TableColumnConfig::new("x", DataType::Int64, false),
                TableColumnConfig::new("y", DataType::Int64, false),
                TableColumnConfig::new("value", DataType::Int64, false),
            ],
            vec!["name".to_string()],
            vec![
                IndexSpec::z_order("xy_z", vec!["x".to_string(), "y".to_string()])
                    .expect("valid")
                    .with_cover_columns(vec!["value".to_string()]),
            ],
        )
        .expect("valid config");
        let model = TableModel::from_config(&config).expect("model");
        let specs = model
            .resolve_index_specs(&config.index_specs)
            .expect("specs");
        let x_idx = *model.columns_by_name.get("x").unwrap();
        let y_idx = *model.columns_by_name.get("y").unwrap();

        // Box query x=5, y=7.
        let mut pred = QueryPredicate::default();
        pred.constraints.insert(
            x_idx,
            PredicateConstraint::IntRange {
                min: Some(5),
                max: Some(5),
            },
        );
        pred.constraints.insert(
            y_idx,
            PredicateConstraint::IntRange {
                min: Some(7),
                max: Some(7),
            },
        );
        let ranges = pred
            .expand_zorder_index_ranges(&model, &specs[0])
            .expect("ranges");
        assert_eq!(ranges.len(), 1);

        // The empty string is the discriminating case: its encoding is the
        // lexicographic minimum, so it is the pk that zero-padding excluded.
        for name in ["", "bob"] {
            let row = KvRow {
                values: vec![
                    CellValue::Utf8(name.to_string()),
                    CellValue::Int64(5),
                    CellValue::Int64(7),
                    CellValue::Int64(100),
                ],
            };
            let stored = encode_secondary_index_key(model.table_prefix, &specs[0], &model, &row)
                .expect("stored");
            assert!(
                ranges[0].start <= stored && stored <= ranges[0].end,
                "zorder range for x=5,y=7 must include stored entry with pk '{name}'"
            );
        }
    }

    #[test]
    fn utf8_pk_behind_lex_index_range_includes_short_pk_rows() {
        // Regression: for a lexicographic index whose TABLE pk is Utf8, the
        // lower bound zero-padded the pk suffix to its reserved key width.
        // A stored entry with the empty-string pk (minimal encoding) sorted
        // below the bound and was missed.
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("name", DataType::Utf8, false),
                TableColumnConfig::new("age", DataType::Int64, false),
            ],
            vec!["name".to_string()],
            vec![IndexSpec::new("age_idx", vec!["age".to_string()]).unwrap()],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let specs = model.resolve_index_specs(&config.index_specs).unwrap();
        let age_idx = *model.columns_by_name.get("age").unwrap();

        let mut pred = QueryPredicate::default();
        pred.constraints.insert(
            age_idx,
            PredicateConstraint::IntRange {
                min: Some(5),
                max: Some(5),
            },
        );
        let start = pred
            .encode_index_bound_key(&model, &specs[0], 1, false)
            .unwrap();
        let end = pred
            .encode_index_bound_key(&model, &specs[0], 1, true)
            .unwrap();

        for name in ["", "bob"] {
            let row = KvRow {
                values: vec![CellValue::Utf8(name.to_string()), CellValue::Int64(5)],
            };
            let stored = encode_secondary_index_key(model.table_prefix, &specs[0], &model, &row)
                .expect("stored index key encodes");
            assert!(
                start <= stored && stored <= end,
                "index range for age=5 must include stored entry with pk '{name}'"
            );
        }
    }

    #[test]
    fn multi_column_index_utf8_prefix_range_includes_min_suffix_rows() {
        // Lexicographic index (a Utf8, b Int64) constrained on the Utf8
        // prefix only: the lower bound must admit the minimal unconstrained
        // suffix (b = i64::MIN encodes to all zeros) and minimal pk.
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("a", DataType::Utf8, false),
                TableColumnConfig::new("b", DataType::Int64, false),
            ],
            vec!["id".to_string()],
            vec![IndexSpec::new("ab_idx", vec!["a".to_string(), "b".to_string()]).unwrap()],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let specs = model.resolve_index_specs(&config.index_specs).unwrap();
        let a_idx = *model.columns_by_name.get("a").unwrap();

        let mut pred = QueryPredicate::default();
        pred.constraints
            .insert(a_idx, PredicateConstraint::StringEq("x".to_string()));
        let start = pred
            .encode_index_bound_key(&model, &specs[0], 1, false)
            .unwrap();
        let end = pred
            .encode_index_bound_key(&model, &specs[0], 1, true)
            .unwrap();

        for (b, id) in [(i64::MIN, i64::MIN), (0, 0), (i64::MAX, i64::MAX)] {
            let row = KvRow {
                values: vec![
                    CellValue::Int64(id),
                    CellValue::Utf8("x".to_string()),
                    CellValue::Int64(b),
                ],
            };
            let stored = encode_secondary_index_key(model.table_prefix, &specs[0], &model, &row)
                .expect("stored index key encodes");
            assert!(
                start <= stored && stored <= end,
                "index range for a='x' must include stored entry with b={b}, id={id}"
            );
        }

        let row = KvRow {
            values: vec![
                CellValue::Int64(0),
                CellValue::Utf8("y".to_string()),
                CellValue::Int64(0),
            ],
        };
        let excluded = encode_secondary_index_key(model.table_prefix, &specs[0], &model, &row)
            .expect("stored index key encodes");
        assert!(
            excluded > end,
            "index range for a='x' must exclude entries for a='y'"
        );
    }

    #[test]
    fn variable_width_column_rejected_in_zorder_index() {
        // Z-order stored keys interleave the actual encoded bytes, but decode
        // and bound construction assume the reserved fixed key width, so a
        // Utf8 z-order key column silently matches no rows (and trips a
        // debug_assert in debug builds). Reject it at resolve time.
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("x", DataType::Int64, false),
                TableColumnConfig::new("region", DataType::Utf8, false),
            ],
            vec!["id".to_string()],
            vec![IndexSpec::z_order("xr_z", vec!["x".to_string(), "region".to_string()]).unwrap()],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let result = model.resolve_index_specs(&config.index_specs);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("z-order key column"));

        // The same column in a lexicographic index stays valid.
        let lex_config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("x", DataType::Int64, false),
                TableColumnConfig::new("region", DataType::Utf8, false),
            ],
            vec!["id".to_string()],
            vec![IndexSpec::new("r_idx", vec!["region".to_string()]).unwrap()],
        )
        .unwrap();
        let lex_model = TableModel::from_config(&lex_config).unwrap();
        assert!(lex_model
            .resolve_index_specs(&lex_config.index_specs)
            .is_ok());
    }

    #[test]
    fn utf8_pk_point_query_range_includes_short_string_row() {
        // Regression: the lower scan bound for a Utf8 primary key used to be
        // zero-padded to the fixed PK width (16), sorting it above the
        // variable-length stored key, so `WHERE name = 'alice'` returned
        // no rows for any name shorter than 16 encoded bytes.
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("name", DataType::Utf8, false),
                TableColumnConfig::new("age", DataType::Int64, false),
            ],
            vec!["name".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let name_idx = *model.columns_by_name.get("name").unwrap();

        for name in [
            "alice",
            "",
            "a",
            "exactly15chars!",
            "longer-than-sixteen-bytes",
        ] {
            let value = CellValue::Utf8(name.to_string());
            let stored = encode_primary_key(0, &[&value], &model).expect("stored key encodes");

            let mut pred = QueryPredicate::default();
            pred.constraints
                .insert(name_idx, PredicateConstraint::StringEq(name.to_string()));
            let ranges = pred
                .primary_key_ranges(&model, exoware_sdk::keys::MAX_KEY_LEN)
                .unwrap();
            assert_eq!(
                ranges.len(),
                1,
                "point query on '{name}' must yield one range"
            );
            assert!(
                ranges[0].start <= stored,
                "lower bound must not exceed stored key for '{name}'"
            );
            assert!(
                stored <= ranges[0].end,
                "stored key must not exceed upper bound for '{name}'"
            );
            assert_eq!(
                ranges[0].start, stored,
                "point lower bound must equal the stored key for '{name}'"
            );
        }

        // Prefix-freeness: the range for 'al' must not admit 'alice'.
        let mut pred = QueryPredicate::default();
        pred.constraints
            .insert(name_idx, PredicateConstraint::StringEq("al".to_string()));
        let ranges = pred
            .primary_key_ranges(&model, exoware_sdk::keys::MAX_KEY_LEN)
            .unwrap();
        let alice = CellValue::Utf8("alice".to_string());
        let alice_key = encode_primary_key(0, &[&alice], &model).expect("stored key encodes");
        assert!(
            alice_key > ranges[0].end,
            "range for 'al' must exclude the stored key for 'alice'"
        );
    }

    #[test]
    fn utf8_pk_prefix_query_range_includes_composite_rows() {
        // Composite PK (name Utf8, id Int64) constrained on name only: the
        // range must admit every id, including i64::MIN, whose ordered
        // encoding is all zeros and therefore sorts lowest.
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("name", DataType::Utf8, false),
                TableColumnConfig::new("id", DataType::Int64, false),
            ],
            vec!["name".to_string(), "id".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let name_idx = *model.columns_by_name.get("name").unwrap();

        let mut pred = QueryPredicate::default();
        pred.constraints
            .insert(name_idx, PredicateConstraint::StringEq("al".to_string()));
        let ranges = pred
            .primary_key_ranges(&model, exoware_sdk::keys::MAX_KEY_LEN)
            .unwrap();
        assert_eq!(ranges.len(), 1);

        for id in [i64::MIN, 0, 42, i64::MAX] {
            let name = CellValue::Utf8("al".to_string());
            let id_value = CellValue::Int64(id);
            let stored =
                encode_primary_key(0, &[&name, &id_value], &model).expect("stored key encodes");
            assert!(
                ranges[0].start <= stored && stored <= ranges[0].end,
                "range for name='al' must include stored key with id={id}"
            );
        }

        let other = CellValue::Utf8("alx".to_string());
        let id_value = CellValue::Int64(0);
        let excluded =
            encode_primary_key(0, &[&other, &id_value], &model).expect("stored key encodes");
        assert!(
            excluded > ranges[0].end,
            "range for name='al' must exclude rows with name='alx'"
        );
    }

    #[test]
    fn utf8_index_point_query_range_includes_min_pk_row() {
        // Regression: the secondary-index lower bound was allocated at the
        // full fixed key width, leaving trailing zeros past the encoded
        // content. A stored entry for a short Utf8 value whose pk suffix
        // encodes to all zeros (id = i64::MIN) sorted below that bound and
        // was missed.
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("region", DataType::Utf8, false),
            ],
            vec!["id".to_string()],
            vec![IndexSpec::new("region_idx", vec!["region".to_string()]).unwrap()],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let specs = model.resolve_index_specs(&config.index_specs).unwrap();
        let region_idx = *model.columns_by_name.get("region").unwrap();

        let mut pred = QueryPredicate::default();
        pred.constraints
            .insert(region_idx, PredicateConstraint::StringEq("us".to_string()));
        let start = pred
            .encode_index_bound_key(&model, &specs[0], 1, false)
            .unwrap();
        let end = pred
            .encode_index_bound_key(&model, &specs[0], 1, true)
            .unwrap();

        for id in [i64::MIN, 0, i64::MAX] {
            let row = KvRow {
                values: vec![CellValue::Int64(id), CellValue::Utf8("us".to_string())],
            };
            let stored = encode_secondary_index_key(model.table_prefix, &specs[0], &model, &row)
                .expect("stored index key encodes");
            assert!(
                start <= stored && stored <= end,
                "index range for region='us' must include stored entry with id={id}"
            );
        }

        let row = KvRow {
            values: vec![CellValue::Int64(0), CellValue::Utf8("ut".to_string())],
        };
        let excluded = encode_secondary_index_key(model.table_prefix, &specs[0], &model, &row)
            .expect("stored index key encodes");
        assert!(
            excluded > end,
            "index range for region='us' must exclude entries for region='ut'"
        );
    }

    #[tokio::test]
    async fn utf8_pk_point_query_returns_row() {
        // Regression: `WHERE name = 'alice'` on a Utf8 primary key returned
        // no rows because the lower scan bound was zero-padded past the
        // variable-length stored key.
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state).await;
        let client = StoreClient::new(&base_url);

        let schema = KvSchema::new(client.unprefixed())
            .table(
                "users",
                vec![
                    TableColumnConfig::new("name", DataType::Utf8, false),
                    TableColumnConfig::new("age", DataType::Int64, false),
                ],
                vec!["name".to_string()],
                vec![],
            )
            .expect("schema");
        let mut writer = schema.batch_writer();
        for (name, age) in [("alice", 30i64), ("bob", 25), ("", 99)] {
            writer
                .insert(
                    "users",
                    vec![CellValue::Utf8(name.to_string()), CellValue::Int64(age)],
                )
                .expect("row");
        }
        writer.flush().await.expect("flush");

        let ctx = SqlContext::new(schema.store().clone());
        ctx.register_schema(schema).expect("register");

        for (name, expected_age) in [("alice", 30i64), ("bob", 25), ("", 99)] {
            let df = ctx
                .sql(&format!("SELECT age FROM users WHERE name = '{name}'"))
                .await
                .expect("plan");
            let batches = df.collect().await.expect("collect");
            let ages: Vec<i64> = batches
                .iter()
                .flat_map(|b| {
                    b.column(0)
                        .as_any()
                        .downcast_ref::<datafusion::arrow::array::Int64Array>()
                        .unwrap()
                        .iter()
                        .map(|v| v.unwrap())
                })
                .collect();
            assert_eq!(
                ages,
                vec![expected_age],
                "point query on name='{name}' must return exactly its row"
            );
        }

        let df = ctx
            .sql("SELECT age FROM users WHERE name = 'al'")
            .await
            .expect("plan");
        let batches = df.collect().await.expect("collect");
        let total: usize = batches.iter().map(|b| b.num_rows()).sum();
        assert_eq!(total, 0, "prefix of a stored name must match nothing");

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn utf8_index_point_query_returns_min_pk_row() {
        // Regression: an index lookup on a short Utf8 value missed rows whose
        // pk suffix encodes to all zeros (id = i64::MIN sorts lowest), because
        // the lower bound was zero-padded past the stored entry. Exercises
        // both index streams: non-covering (point lookup) and covering.
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state).await;
        let client = StoreClient::new(&base_url);

        let schema = KvSchema::new(client.unprefixed())
            .table(
                "orders_nc",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("region", DataType::Utf8, false),
                    TableColumnConfig::new("amount", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![IndexSpec::new("region_idx", vec!["region".to_string()]).expect("valid")],
            )
            .expect("schema")
            .table(
                "orders_cov",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("region", DataType::Utf8, false),
                    TableColumnConfig::new("amount", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![IndexSpec::new("region_idx", vec!["region".to_string()])
                    .expect("valid")
                    .with_cover_columns(vec!["amount".to_string()])],
            )
            .expect("schema");
        let mut writer = schema.batch_writer();
        for table in ["orders_nc", "orders_cov"] {
            writer
                .insert(
                    table,
                    vec![
                        CellValue::Int64(i64::MIN),
                        CellValue::Utf8("us".to_string()),
                        CellValue::Int64(7),
                    ],
                )
                .expect("row");
            writer
                .insert(
                    table,
                    vec![
                        CellValue::Int64(1),
                        CellValue::Utf8("eu".to_string()),
                        CellValue::Int64(8),
                    ],
                )
                .expect("row");
        }
        writer.flush().await.expect("flush");

        let ctx = SqlContext::new(schema.store().clone());
        ctx.register_schema(schema).expect("register");

        for table in ["orders_nc", "orders_cov"] {
            let df = ctx
                .sql(&format!("SELECT amount FROM {table} WHERE region = 'us'"))
                .await
                .expect("plan");
            let batches = df.collect().await.expect("collect");
            let amounts: Vec<i64> = batches
                .iter()
                .flat_map(|b| {
                    b.column(0)
                        .as_any()
                        .downcast_ref::<datafusion::arrow::array::Int64Array>()
                        .unwrap()
                        .iter()
                        .map(|v| v.unwrap())
                })
                .collect();
            assert_eq!(
                amounts,
                vec![7],
                "index lookup on {table} must return the id=i64::MIN row"
            );
        }

        let _ = shutdown_tx.send(());
    }

    #[test]
    fn float64_index_bounds_include_infinity() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("val", DataType::Float64, false),
            ],
            vec!["id".to_string()],
            vec![IndexSpec::new("val_idx", vec!["val".to_string()]).unwrap()],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let specs = model.resolve_index_specs(&config.index_specs).unwrap();

        let pred = QueryPredicate::default();
        let start = pred
            .encode_index_bound_key(&model, &specs[0], 0, false)
            .unwrap();
        let end = pred
            .encode_index_bound_key(&model, &specs[0], 0, true)
            .unwrap();

        let neg_inf_row = KvRow {
            values: vec![CellValue::Int64(1), CellValue::Float64(f64::NEG_INFINITY)],
        };
        let pos_inf_row = KvRow {
            values: vec![CellValue::Int64(2), CellValue::Float64(f64::INFINITY)],
        };

        let neg_inf_key =
            encode_secondary_index_key(model.table_prefix, &specs[0], &model, &neg_inf_row)
                .unwrap();
        let pos_inf_key =
            encode_secondary_index_key(model.table_prefix, &specs[0], &model, &pos_inf_row)
                .unwrap();

        assert!(
            neg_inf_key >= start,
            "NEG_INFINITY row key must be within scan start bound"
        );
        assert!(
            pos_inf_key <= end,
            "INFINITY row key must be within scan end bound"
        );
    }

    #[test]
    fn distinct_table_prefixes_produce_non_overlapping_pk_ranges() {
        let range_a = primary_key_prefix_range(1);
        let range_b = primary_key_prefix_range(2);
        assert!(
            range_a.end < range_b.start,
            "table prefix 1 pk range must be entirely below table prefix 2"
        );
    }

    #[test]
    fn distinct_table_prefixes_isolate_primary_keys() {
        let model_1 = simple_int64_model(1);
        let model_2 = simple_int64_model(2);
        let pk = CellValue::Int64(42);
        let key_a = encode_primary_key(1, &[&pk], &model_1).expect("pk key encodes");
        let key_b = encode_primary_key(2, &[&pk], &model_2).expect("pk key encodes");
        assert_ne!(key_a, key_b, "same PK under different prefixes must differ");
        assert!(
            decode_primary_key(1, &key_a, &model_1).is_some(),
            "key_a must decode under prefix 1"
        );
        assert!(
            decode_primary_key(2, &key_a, &model_2).is_none(),
            "key_a must NOT decode under prefix 2"
        );
        assert!(
            decode_primary_key(2, &key_b, &model_2).is_some(),
            "key_b must decode under prefix 2"
        );
    }

    #[test]
    fn distinct_table_prefixes_isolate_secondary_keys() {
        let config_a = KvTableConfig::new(
            10,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("name", DataType::Utf8, false),
            ],
            vec!["id".to_string()],
            vec![IndexSpec::new("name_idx", vec!["name".to_string()]).unwrap()],
        )
        .unwrap();
        let config_b = KvTableConfig::new(
            11,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("name", DataType::Utf8, false),
            ],
            vec!["id".to_string()],
            vec![IndexSpec::new("name_idx", vec!["name".to_string()]).unwrap()],
        )
        .unwrap();

        let model_a = TableModel::from_config(&config_a).unwrap();
        let specs_a = model_a.resolve_index_specs(&config_a.index_specs).unwrap();
        let model_b = TableModel::from_config(&config_b).unwrap();
        let specs_b = model_b.resolve_index_specs(&config_b.index_specs).unwrap();

        let row = KvRow {
            values: vec![CellValue::Int64(1), CellValue::Utf8("alice".to_string())],
        };
        let key_a =
            encode_secondary_index_key(model_a.table_prefix, &specs_a[0], &model_a, &row).unwrap();
        let key_b =
            encode_secondary_index_key(model_b.table_prefix, &specs_b[0], &model_b, &row).unwrap();

        assert_ne!(
            key_a, key_b,
            "same row under different prefixes must differ"
        );
        assert!(
            decode_secondary_index_key(model_a.table_prefix, &specs_a[0], &model_a, &key_a)
                .is_some()
        );
        assert!(
            decode_secondary_index_key(model_a.table_prefix, &specs_a[0], &model_a, &key_b)
                .is_none(),
            "key from table B must not decode under table A's prefix"
        );
    }

    #[test]
    fn table_prefix_stored_in_model() {
        let config = KvTableConfig::new(
            12,
            vec![TableColumnConfig::new("id", DataType::Int64, false)],
            vec!["id".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        assert_eq!(model.table_prefix, 12);
    }

    #[test]
    fn codec_layout_places_payload_bytes_after_family_prefix() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::FixedSizeBinary(16), false),
                TableColumnConfig::new("bucket", DataType::FixedSizeBinary(16), false),
            ],
            vec!["id".to_string()],
            vec![IndexSpec::new("bucket_idx", vec!["bucket".to_string()]).unwrap()],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let spec = model
            .resolve_index_specs(&config.index_specs)
            .unwrap()
            .remove(0);

        let primary_prefix = primary_key_prefix(model.table_prefix).unwrap();
        let index_prefix = secondary_index_prefix(model.table_prefix, spec.id).unwrap();

        let mut primary_payload_bytes = HashSet::new();
        let mut secondary_payload_bytes = HashSet::new();

        for first_byte in 0u8..=255 {
            let mut id = vec![0u8; 16];
            id[0] = first_byte;
            let mut bucket = vec![0u8; 16];
            bucket[0] = first_byte;

            let pk = CellValue::FixedSizeBinary(id.clone());
            let primary = encode_primary_key(model.table_prefix, &[&pk], &model).unwrap();
            // The family prefix bytes are fixed; the payload begins byte-aligned
            // immediately after them.
            assert_eq!(
                &primary[..FAMILY_PREFIX_LEN],
                primary_prefix.as_bytes().as_ref()
            );
            primary_payload_bytes.insert(primary[FAMILY_PREFIX_LEN]);

            let row = KvRow {
                values: vec![
                    CellValue::FixedSizeBinary(id),
                    CellValue::FixedSizeBinary(bucket.clone()),
                ],
            };
            let index =
                encode_secondary_index_key(model.table_prefix, &spec, &model, &row).unwrap();
            assert_eq!(
                &index[..FAMILY_PREFIX_LEN],
                index_prefix.as_bytes().as_ref()
            );
            secondary_payload_bytes.insert(index[FAMILY_PREFIX_LEN]);
        }

        // Both families use a byte-aligned one-byte packed family prefix, so
        // varying the first payload byte spans all 256 values in the byte right
        // after the prefix.
        assert_eq!(primary_payload_bytes.len(), 256);
        assert_eq!(secondary_payload_bytes.len(), 256);
    }

    #[test]
    fn kv_schema_auto_assigns_sequential_prefixes() {
        let client = StoreClient::new("http://localhost:8080");
        let schema = KvSchema::new(client.unprefixed())
            .table(
                "alpha",
                vec![TableColumnConfig::new("id", DataType::Int64, false)],
                vec!["id".to_string()],
                vec![],
            )
            .unwrap()
            .table(
                "beta",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("name", DataType::Utf8, false),
                ],
                vec!["id".to_string()],
                vec![],
            )
            .unwrap()
            .table(
                "gamma",
                vec![TableColumnConfig::new("id", DataType::Int64, false)],
                vec!["id".to_string()],
                vec![],
            )
            .unwrap();

        assert_eq!(schema.table_count(), 3);
    }

    #[test]
    fn kv_schema_allows_max_codec_table_count_and_rejects_overflow() {
        let client = StoreClient::new("http://localhost:8080");
        let mut schema = KvSchema::new(client.unprefixed());
        for idx in 0..MAX_TABLES {
            schema = schema
                .table(
                    format!("t{idx}"),
                    vec![TableColumnConfig::new("id", DataType::Int64, false)],
                    vec!["id".to_string()],
                    vec![],
                )
                .expect("tables up to codec capacity should be accepted");
        }
        assert_eq!(schema.table_count(), MAX_TABLES);

        let overflow = schema.table(
            "overflow",
            vec![TableColumnConfig::new("id", DataType::Int64, false)],
            vec!["id".to_string()],
            vec![],
        );
        match overflow {
            Ok(_) => panic!("overflow table should be rejected"),
            Err(err) => assert!(
                err.to_string().contains(&format!(
                    "too many tables for key layout (max {MAX_TABLES})"
                )),
                "overflow table should be rejected with key-layout error"
            ),
        }
    }

    #[test]
    fn sequential_prefixes_produce_non_overlapping_pk_ranges() {
        let range_a = primary_key_prefix_range(0);
        let range_b = primary_key_prefix_range(1);
        let range_c = primary_key_prefix_range(2);
        assert!(range_a.end < range_b.start);
        assert!(range_b.end < range_c.start);
    }

    #[test]
    fn sequential_prefixes_isolate_primary_keys() {
        let model_0 = simple_int64_model(0);
        let model_1 = simple_int64_model(1);
        let pk = CellValue::Int64(42);
        let key_a = encode_primary_key(0, &[&pk], &model_0).expect("pk key encodes");
        let key_b = encode_primary_key(1, &[&pk], &model_1).expect("pk key encodes");
        assert_ne!(key_a, key_b);
        assert!(decode_primary_key(0, &key_a, &model_0).is_some());
        assert!(decode_primary_key(1, &key_a, &model_1).is_none());
        assert!(decode_primary_key(0, &key_b, &model_0).is_none());
        assert!(decode_primary_key(1, &key_b, &model_1).is_some());
    }

    #[test]
    fn sequential_prefixes_isolate_secondary_keys() {
        let config_a = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("name", DataType::Utf8, false),
            ],
            vec!["id".to_string()],
            vec![IndexSpec::new("name_idx", vec!["name".to_string()]).unwrap()],
        )
        .unwrap();
        let config_b = KvTableConfig::new(
            1,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("name", DataType::Utf8, false),
            ],
            vec!["id".to_string()],
            vec![IndexSpec::new("name_idx", vec!["name".to_string()]).unwrap()],
        )
        .unwrap();

        let model_a = TableModel::from_config(&config_a).unwrap();
        let specs_a = model_a.resolve_index_specs(&config_a.index_specs).unwrap();
        let model_b = TableModel::from_config(&config_b).unwrap();
        let specs_b = model_b.resolve_index_specs(&config_b.index_specs).unwrap();

        let row = KvRow {
            values: vec![CellValue::Int64(1), CellValue::Utf8("alice".to_string())],
        };
        let key_a =
            encode_secondary_index_key(model_a.table_prefix, &specs_a[0], &model_a, &row).unwrap();
        let key_b =
            encode_secondary_index_key(model_b.table_prefix, &specs_b[0], &model_b, &row).unwrap();
        assert_ne!(key_a, key_b);
        assert!(
            decode_secondary_index_key(model_a.table_prefix, &specs_a[0], &model_a, &key_b)
                .is_none(),
            "key from prefix 1 must not decode under prefix 0"
        );
    }

    #[tokio::test]
    async fn kv_schema_register_all_enables_join() {
        let store = StoreClient::new("http://localhost:8080").unprefixed();
        let ctx = SqlContext::new(store.clone());

        let result = KvSchema::new(store)
            .table(
                "customers",
                vec![
                    TableColumnConfig::new("customer_id", DataType::Int64, false),
                    TableColumnConfig::new("name", DataType::Utf8, false),
                ],
                vec!["customer_id".to_string()],
                vec![],
            )
            .unwrap()
            .table(
                "orders",
                vec![
                    TableColumnConfig::new("order_id", DataType::Int64, false),
                    TableColumnConfig::new("customer_id", DataType::Int64, false),
                    TableColumnConfig::new("amount", DataType::Int64, false),
                ],
                vec!["order_id".to_string()],
                vec![IndexSpec::new("cust_idx", vec!["customer_id".to_string()]).unwrap()],
            )
            .unwrap()
            .register_all(&ctx);

        assert!(
            result.is_ok(),
            "register_all must succeed: {:?}",
            result.err()
        );

        let plan = ctx
            .sql(
                "SELECT c.name, o.order_id, o.amount \
                 FROM orders o \
                 JOIN customers c ON o.customer_id = c.customer_id",
            )
            .await;
        assert!(
            plan.is_ok(),
            "JOIN query must plan successfully: {:?}",
            plan.err()
        );
    }

    #[tokio::test]
    async fn kv_schema_three_way_join() {
        let client = StoreClient::new("http://localhost:8080");
        let ctx = SqlContext::new(client.unprefixed());

        let schema = KvSchema::new(client.unprefixed())
            .table(
                "products",
                vec![
                    TableColumnConfig::new("product_id", DataType::Int64, false),
                    TableColumnConfig::new("name", DataType::Utf8, false),
                    TableColumnConfig::new("price", DataType::Int64, false),
                ],
                vec!["product_id".to_string()],
                vec![],
            )
            .unwrap()
            .table(
                "line_items",
                vec![
                    TableColumnConfig::new("item_id", DataType::Int64, false),
                    TableColumnConfig::new("order_id", DataType::Int64, false),
                    TableColumnConfig::new("product_id", DataType::Int64, false),
                    TableColumnConfig::new("qty", DataType::Int64, false),
                ],
                vec!["item_id".to_string()],
                vec![
                    IndexSpec::new("prod_idx", vec!["product_id".to_string()]).unwrap(),
                    IndexSpec::new("order_idx", vec!["order_id".to_string()]).unwrap(),
                ],
            )
            .unwrap()
            .table(
                "orders",
                vec![
                    TableColumnConfig::new("order_id", DataType::Int64, false),
                    TableColumnConfig::new("customer", DataType::Utf8, false),
                ],
                vec!["order_id".to_string()],
                vec![],
            )
            .unwrap();
        ctx.register_schema(schema).unwrap();

        let plan = ctx
            .sql(
                "SELECT o.customer, p.name, li.qty \
                 FROM line_items li \
                 JOIN products p ON li.product_id = p.product_id \
                 JOIN orders o ON li.order_id = o.order_id",
            )
            .await;
        assert!(plan.is_ok(), "three-way JOIN must plan: {:?}", plan.err());
    }

    #[test]
    fn nullable_column_accepted_in_config() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("name", DataType::Utf8, true),
            ],
            vec!["id".to_string()],
            vec![],
        );
        assert!(config.is_ok());
    }

    #[test]
    fn nullable_column_rejected_in_index() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("name", DataType::Utf8, true),
            ],
            vec!["id".to_string()],
            vec![IndexSpec::new("name_idx", vec!["name".to_string()]).unwrap()],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let result = model.resolve_index_specs(&config.index_specs);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("nullable"));
    }

    #[test]
    fn base_row_round_trip_with_null() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("label", DataType::Utf8, true),
                TableColumnConfig::new("score", DataType::Int64, true),
            ],
            vec!["id".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let row = KvRow {
            values: vec![CellValue::Int64(1), CellValue::Null, CellValue::Int64(42)],
        };
        let encoded = encode_base_row_value(&row, &model).unwrap();
        let decoded = decode_base_row(vec![CellValue::Int64(1)], &encoded, &model).unwrap();
        assert!(matches!(&decoded.values[0], CellValue::Int64(1)));
        assert!(matches!(&decoded.values[1], CellValue::Null));
        assert!(matches!(&decoded.values[2], CellValue::Int64(42)));
    }

    #[test]
    fn null_does_not_match_equality_constraint() {
        assert!(!matches_constraint(
            &CellValue::Null,
            &PredicateConstraint::StringEq("x".to_string())
        ));
        assert!(!matches_constraint(
            &CellValue::Null,
            &PredicateConstraint::IntRange {
                min: Some(0),
                max: Some(10)
            }
        ));
    }

    #[test]
    fn is_null_constraint_matches() {
        assert!(matches_constraint(
            &CellValue::Null,
            &PredicateConstraint::IsNull
        ));
        assert!(!matches_constraint(
            &CellValue::Utf8("x".to_string()),
            &PredicateConstraint::IsNull
        ));
        assert!(!matches_constraint(
            &CellValue::Null,
            &PredicateConstraint::IsNotNull
        ));
        assert!(matches_constraint(
            &CellValue::Int64(5),
            &PredicateConstraint::IsNotNull
        ));
    }

    #[test]
    fn string_in_constraint_matches() {
        let constraint =
            PredicateConstraint::StringIn(vec!["us-east".to_string(), "us-west".to_string()]);
        assert!(matches_constraint(
            &CellValue::Utf8("us-east".to_string()),
            &constraint,
        ));
        assert!(matches_constraint(
            &CellValue::Utf8("us-west".to_string()),
            &constraint,
        ));
        assert!(!matches_constraint(
            &CellValue::Utf8("eu-central".to_string()),
            &constraint,
        ));
    }

    #[test]
    fn int_in_constraint_matches() {
        let constraint = PredicateConstraint::IntIn(vec![1, 2, 3]);
        assert!(matches_constraint(&CellValue::Int64(1), &constraint));
        assert!(matches_constraint(&CellValue::Int64(3), &constraint));
        assert!(!matches_constraint(&CellValue::Int64(4), &constraint));
    }

    #[test]
    fn oversized_utf8_primary_key_constraint_is_empty_terminal_range() {
        let too_large = "a".repeat(exoware_sdk::keys::MAX_KEY_LEN + 1);
        match primary_key_range_constraint(
            ColumnKind::Utf8,
            &PredicateConstraint::StringEq(too_large),
        ) {
            PrimaryKeyRangeConstraint::Terminal(spans) => assert!(
                spans.is_empty(),
                "unencodable UTF-8 PK equality should be impossible"
            ),
            other => panic!("unexpected oversized UTF-8 PK constraint: {other:?}"),
        }
    }

    #[test]
    fn in_predicate_generates_multiple_index_ranges() {
        let (model, specs) = test_model();
        let region_idx = *model.columns_by_name.get("region").unwrap();
        let mut pred = QueryPredicate::default();
        pred.constraints.insert(
            region_idx,
            PredicateConstraint::StringIn(vec!["us-east".to_string(), "us-west".to_string()]),
        );
        let access_plan = ScanAccessPlan::new(&model, &Some(vec![]), &pred);
        let plan = pred
            .choose_index_plan(&model, &specs, &access_plan, exoware_sdk::keys::MAX_KEY_LEN)
            .expect("should find index");
        assert_eq!(plan.ranges.len(), 2);
    }

    #[test]
    fn int_in_generates_multiple_pk_ranges() {
        let (model, _specs) = test_model();
        let mut pred = QueryPredicate::default();
        pred.constraints.insert(
            model.primary_key_indices[0],
            PredicateConstraint::IntIn(vec![200, 100, 300]),
        );
        let ranges = pred
            .primary_key_ranges(&model, exoware_sdk::keys::MAX_KEY_LEN)
            .unwrap();
        assert_eq!(ranges.len(), 3);
        let expected_starts = [100, 200, 300]
            .into_iter()
            .map(|id| {
                let value = CellValue::Int64(id);
                encode_primary_key_bound(model.table_prefix, &[&value], &model, false)
                    .expect("primary key lower bound")
            })
            .collect::<Vec<_>>();
        assert_eq!(
            ranges
                .iter()
                .map(|range| range.start.clone())
                .collect::<Vec<_>>(),
            expected_starts,
            "primary_key_ranges should sort terminal IN ranges by encoded start key"
        );
    }

    #[test]
    fn duplicate_int_in_values_deduplicated() {
        let (model, _specs) = test_model();
        // Use the PK column "order_id" for the IN list
        let filter = Expr::InList(datafusion::logical_expr::expr::InList {
            expr: Box::new(Expr::Column(datafusion::common::Column::new_unqualified(
                "order_id",
            ))),
            list: vec![
                Expr::Literal(ScalarValue::Int64(Some(5)), None),
                Expr::Literal(ScalarValue::Int64(Some(5)), None),
                Expr::Literal(ScalarValue::Int64(Some(10)), None),
            ],
            negated: false,
        });
        let pred = QueryPredicate::from_filters(&[filter], &model);
        let ranges = pred
            .primary_key_ranges(&model, exoware_sdk::keys::MAX_KEY_LEN)
            .unwrap();
        assert_eq!(
            ranges.len(),
            2,
            "duplicate IN values must be deduped, producing 2 ranges not 3"
        );
    }

    #[test]
    fn duplicate_uint64_in_values_deduplicated() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::UInt64, false),
                TableColumnConfig::new("name", DataType::Utf8, false),
            ],
            vec!["id".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let filter = Expr::InList(datafusion::logical_expr::expr::InList {
            expr: Box::new(Expr::Column(datafusion::common::Column::new_unqualified(
                "id",
            ))),
            list: vec![
                Expr::Literal(ScalarValue::UInt64(Some(100)), None),
                Expr::Literal(ScalarValue::UInt64(Some(100)), None),
                Expr::Literal(ScalarValue::UInt64(Some(200)), None),
            ],
            negated: false,
        });
        let pred = QueryPredicate::from_filters(&[filter], &model);
        let ranges = pred
            .primary_key_ranges(&model, exoware_sdk::keys::MAX_KEY_LEN)
            .unwrap();
        assert_eq!(
            ranges.len(),
            2,
            "duplicate UInt64 IN values must be deduped"
        );
    }

    #[test]
    fn duplicate_fixed_size_binary_in_values_deduplicated() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("hash", DataType::FixedSizeBinary(16), false),
                TableColumnConfig::new("val", DataType::Int64, false),
            ],
            vec!["hash".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let dup_val = vec![0xAA; 16];
        let other_val = vec![0xBB; 16];
        let filter = Expr::InList(datafusion::logical_expr::expr::InList {
            expr: Box::new(Expr::Column(datafusion::common::Column::new_unqualified(
                "hash",
            ))),
            list: vec![
                Expr::Literal(
                    ScalarValue::FixedSizeBinary(16, Some(dup_val.clone())),
                    None,
                ),
                Expr::Literal(ScalarValue::FixedSizeBinary(16, Some(dup_val)), None),
                Expr::Literal(ScalarValue::FixedSizeBinary(16, Some(other_val)), None),
            ],
            negated: false,
        });
        let pred = QueryPredicate::from_filters(&[filter], &model);
        let ranges = pred
            .primary_key_ranges(&model, exoware_sdk::keys::MAX_KEY_LEN)
            .unwrap();
        assert_eq!(
            ranges.len(),
            2,
            "duplicate FixedSizeBinary IN values must be deduped"
        );
    }

    #[test]
    fn composite_utf8_primary_key_prefix_overflow_produces_no_ranges() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("a", DataType::Utf8, false),
                TableColumnConfig::new("b", DataType::Utf8, false),
            ],
            vec!["a".to_string(), "b".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let capacity = model.primary_key_prefix.max_payload_len();
        let a = "a".repeat(capacity - 10);
        let b = "b".repeat(10);
        let a_width = encode_string_variable(&a).expect("a should encode").len();
        let b_width = encode_string_variable(&b).expect("b should encode").len();
        assert!(a_width <= capacity, "first component should fit alone");
        assert!(
            a_width + b_width > capacity,
            "composite UTF-8 prefix should overflow"
        );

        let mut pred = QueryPredicate::default();
        pred.constraints.insert(0, PredicateConstraint::StringEq(a));
        pred.constraints.insert(1, PredicateConstraint::StringEq(b));

        let ranges = pred
            .primary_key_ranges(&model, exoware_sdk::keys::MAX_KEY_LEN)
            .unwrap();
        assert!(
            ranges.is_empty(),
            "overflowing composite UTF-8 PK equality can never match"
        );
    }

    #[test]
    fn or_equalities_extracted_as_in_list() {
        let (model, _) = test_model();
        let expr = Expr::BinaryExpr(datafusion::logical_expr::BinaryExpr {
            left: Box::new(Expr::BinaryExpr(datafusion::logical_expr::BinaryExpr {
                left: Box::new(Expr::Column(datafusion::common::Column::new_unqualified(
                    "region",
                ))),
                op: Operator::Eq,
                right: Box::new(Expr::Literal(
                    ScalarValue::Utf8(Some("us-east".to_string())),
                    None,
                )),
            })),
            op: Operator::Or,
            right: Box::new(Expr::BinaryExpr(datafusion::logical_expr::BinaryExpr {
                left: Box::new(Expr::Column(datafusion::common::Column::new_unqualified(
                    "region",
                ))),
                op: Operator::Eq,
                right: Box::new(Expr::Literal(
                    ScalarValue::Utf8(Some("us-west".to_string())),
                    None,
                )),
            })),
        });
        let result = extract_or_in_column(&expr, &model);
        assert!(result.is_some());
        let (col, vals) = result.unwrap();
        assert_eq!(col, "region");
        assert_eq!(vals.len(), 2);
    }

    #[test]
    fn or_equalities_on_float64_are_not_pushdown_supported() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("score", DataType::Float64, false),
            ],
            vec!["id".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();

        let filter = col("score")
            .eq(Expr::Literal(ScalarValue::Float64(Some(1.0)), None))
            .or(col("score").eq(Expr::Literal(ScalarValue::Float64(Some(2.0)), None)));

        assert!(
            !QueryPredicate::supports_filter(&filter, &model),
            "OR-equality pushdown should be disabled for Float64 because apply_in_list cannot enforce it"
        );

        let pred = QueryPredicate::from_filters(&[filter], &model);
        assert!(!pred.contradiction);
        assert!(
            pred.constraints.is_empty(),
            "unsupported OR predicate must not contribute pushdown constraints"
        );
    }

    #[test]
    fn batch_writer_encodes_rows_across_tables() {
        let client = StoreClient::new("http://localhost:8080");
        let schema = KvSchema::new(client.unprefixed())
            .table(
                "customers",
                vec![
                    TableColumnConfig::new("customer_id", DataType::Int64, false),
                    TableColumnConfig::new("name", DataType::Utf8, false),
                ],
                vec!["customer_id".to_string()],
                vec![],
            )
            .unwrap()
            .table(
                "orders",
                vec![
                    TableColumnConfig::new("order_id", DataType::Int64, false),
                    TableColumnConfig::new("customer_id", DataType::Int64, false),
                    TableColumnConfig::new("amount", DataType::Int64, false),
                ],
                vec!["order_id".to_string()],
                vec![IndexSpec::new("cust_idx", vec!["customer_id".to_string()]).unwrap()],
            )
            .unwrap();

        let mut writer = schema.batch_writer();
        writer
            .insert(
                "customers",
                vec![CellValue::Int64(1), CellValue::Utf8("Alice".to_string())],
            )
            .unwrap();
        writer
            .insert(
                "orders",
                vec![
                    CellValue::Int64(100),
                    CellValue::Int64(1),
                    CellValue::Int64(4999),
                ],
            )
            .unwrap();
        writer
            .insert(
                "orders",
                vec![
                    CellValue::Int64(101),
                    CellValue::Int64(1),
                    CellValue::Int64(2999),
                ],
            )
            .unwrap();

        // 1 customer base row + 2 order base rows + 2 order index rows = 5
        assert_eq!(writer.pending_entry_count(), 5);
    }

    #[test]
    fn batch_writer_rejects_unknown_table() {
        let client = StoreClient::new("http://localhost:8080");
        let schema = KvSchema::new(client.unprefixed())
            .table(
                "t1",
                vec![TableColumnConfig::new("id", DataType::Int64, false)],
                vec!["id".to_string()],
                vec![],
            )
            .unwrap();

        let mut writer = schema.batch_writer();
        let result = writer.insert("nonexistent", vec![CellValue::Int64(1)]);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("unknown table"));
    }

    #[test]
    fn batch_writer_rejects_wrong_column_count() {
        let client = StoreClient::new("http://localhost:8080");
        let schema = KvSchema::new(client.unprefixed())
            .table(
                "t1",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("name", DataType::Utf8, false),
                ],
                vec!["id".to_string()],
                vec![],
            )
            .unwrap();

        let mut writer = schema.batch_writer();
        let result = writer.insert("t1", vec![CellValue::Int64(1)]);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("expected 2"));
    }

    #[test]
    fn batch_writer_rejects_non_pk_type_mismatch() {
        let client = StoreClient::new("http://localhost:8080");
        let schema = KvSchema::new(client.unprefixed())
            .table(
                "t1",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("amount", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![],
            )
            .unwrap();

        let mut writer = schema.batch_writer();
        let result = writer.insert(
            "t1",
            vec![CellValue::Int64(1), CellValue::Utf8("bad".to_string())],
        );
        assert!(
            matches!(
                result.unwrap_err(),
                DataFusionError::Plan(msg)
                    if msg == "column 'amount' type mismatch (expected Int64, got Utf8(\"bad\"))"
            ),
            "non-PK schema-invalid values must be rejected at insert-time"
        );
    }

    #[test]
    fn batch_writer_entries_use_distinct_table_prefixes() {
        let client = StoreClient::new("http://localhost:8080");
        let schema = KvSchema::new(client.unprefixed())
            .table(
                "a",
                vec![TableColumnConfig::new("id", DataType::Int64, false)],
                vec!["id".to_string()],
                vec![],
            )
            .unwrap()
            .table(
                "b",
                vec![TableColumnConfig::new("id", DataType::Int64, false)],
                vec!["id".to_string()],
                vec![],
            )
            .unwrap();

        let mut writer = schema.batch_writer();
        writer.insert("a", vec![CellValue::Int64(42)]).unwrap();
        writer.insert("b", vec![CellValue::Int64(42)]).unwrap();

        assert_eq!(writer.pending_entry_count(), 2);
        assert_ne!(
            writer.pending_entries[0].0, writer.pending_entries[1].0,
            "same PK in different tables must produce different keys"
        );
        assert_ne!(
            writer.pending_entries[0].0[0], writer.pending_entries[1].0[0],
            "table prefix byte must differ"
        );
    }

    #[tokio::test]
    async fn batch_writer_trait_failure_requeues_prepared_before_new_pending() {
        let client = StoreClient::new("http://localhost:8080");
        let schema = KvSchema::new(client.unprefixed())
            .table(
                "t",
                vec![TableColumnConfig::new("id", DataType::Int64, false)],
                vec!["id".to_string()],
                vec![],
            )
            .unwrap();

        let mut writer = schema.batch_writer();
        writer.insert("t", vec![CellValue::Int64(1)]).unwrap();
        let prepared = writer.prepare_upload().unwrap().expect("prepared row");
        assert_eq!(prepared.request_id(), 0);
        assert_eq!(prepared.entry_count(), 1);

        writer.insert("t", vec![CellValue::Int64(2)]).unwrap();
        StoreWriteBatchUpload::mark_upload_failed(&writer, prepared, "commit failed".to_string())
            .await;
        assert_eq!(writer.pending_entry_count(), 2);

        let retry = writer.prepare_upload().unwrap().expect("retry row");
        assert_eq!(retry.request_id(), 0);
        assert_eq!(retry.entry_count(), 1);
        let next = writer.prepare_upload().unwrap().expect("new pending row");
        assert_eq!(next.request_id(), 1);
        assert_eq!(next.entry_count(), 1);
    }

    #[test]
    fn batch_writer_supports_nullable_columns() {
        let client = StoreClient::new("http://localhost:8080");
        let schema = KvSchema::new(client.unprefixed())
            .table(
                "t",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("note", DataType::Utf8, true),
                ],
                vec!["id".to_string()],
                vec![],
            )
            .unwrap();

        let mut writer = schema.batch_writer();
        writer
            .insert("t", vec![CellValue::Int64(1), CellValue::Null])
            .unwrap();
        assert_eq!(writer.pending_entry_count(), 1);
    }

    #[test]
    fn non_nullable_column_rejects_null_in_batch_writer() {
        let client = StoreClient::new("http://localhost:8080");
        let schema = KvSchema::new(client.unprefixed())
            .table(
                "t",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("name", DataType::Utf8, false),
                    TableColumnConfig::new("note", DataType::Utf8, true),
                ],
                vec!["id".to_string()],
                vec![],
            )
            .unwrap();

        // NULL in non-nullable column "name" must fail
        let mut writer = schema.batch_writer();
        let result = writer.insert(
            "t",
            vec![
                CellValue::Int64(1),
                CellValue::Null,
                CellValue::Utf8("ok".to_string()),
            ],
        );
        assert!(
            matches!(
                result.unwrap_err(),
                DataFusionError::Plan(msg)
                    if msg == "column 'name' is not nullable but received NULL"
            ),
            "NULL in a non-nullable column must be rejected at insert-time"
        );

        // NULL in nullable column "note" must succeed
        let mut writer = schema.batch_writer();
        writer
            .insert(
                "t",
                vec![
                    CellValue::Int64(1),
                    CellValue::Utf8("Alice".to_string()),
                    CellValue::Null,
                ],
            )
            .unwrap();
        assert_eq!(writer.pending_entry_count(), 1);

        // All non-null values must succeed
        let mut writer = schema.batch_writer();
        writer
            .insert(
                "t",
                vec![
                    CellValue::Int64(1),
                    CellValue::Utf8("Alice".to_string()),
                    CellValue::Utf8("hello".to_string()),
                ],
            )
            .unwrap();
        assert_eq!(writer.pending_entry_count(), 1);
    }

    #[test]
    fn uint64_column_accepted() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::UInt64, false),
                TableColumnConfig::new("name", DataType::Utf8, false),
            ],
            vec!["id".to_string()],
            vec![],
        );
        assert!(config.is_ok());
    }

    #[test]
    fn uint64_primary_key_round_trip() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::UInt64, false),
                TableColumnConfig::new("label", DataType::Utf8, false),
            ],
            vec!["id".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let row = KvRow {
            values: vec![
                CellValue::UInt64(u64::MAX),
                CellValue::Utf8("max".to_string()),
            ],
        };
        let encoded = encode_base_row_value(&row, &model).unwrap();
        let pk = row
            .primary_key_values(&model)
            .into_iter()
            .cloned()
            .collect::<Vec<_>>();
        let decoded = decode_base_row(pk, &encoded, &model).unwrap();
        assert!(matches!(&decoded.values[0], CellValue::UInt64(v) if *v == u64::MAX));
        assert!(matches!(&decoded.values[1], CellValue::Utf8(v) if v == "max"));
    }

    #[test]
    fn string_primary_key_accepted() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("code", DataType::Utf8, false),
                TableColumnConfig::new("value", DataType::Int64, false),
            ],
            vec!["code".to_string()],
            vec![],
        );
        assert!(config.is_ok());
    }

    #[test]
    fn fixed_size_binary_primary_key_round_trip() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("hash", DataType::FixedSizeBinary(32), false),
                TableColumnConfig::new("amount", DataType::Int64, false),
            ],
            vec!["hash".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let hash_val = vec![0xABu8; 32];
        let row = KvRow {
            values: vec![
                CellValue::FixedSizeBinary(hash_val.clone()),
                CellValue::Int64(100),
            ],
        };
        let encoded = encode_base_row_value(&row, &model).unwrap();
        let pk = row
            .primary_key_values(&model)
            .into_iter()
            .cloned()
            .collect::<Vec<_>>();
        let decoded = decode_base_row(pk, &encoded, &model).unwrap();
        assert!(matches!(&decoded.values[0], CellValue::FixedSizeBinary(v) if *v == hash_val));
    }

    #[test]
    fn fixed_size_binary_key_rejects_wrong_length() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("hash", DataType::FixedSizeBinary(16), false),
                TableColumnConfig::new("amount", DataType::Int64, false),
            ],
            vec!["hash".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();

        // Too short (10 bytes for a 16-byte column)
        let short_row = KvRow {
            values: vec![
                CellValue::FixedSizeBinary(vec![0xAB; 10]),
                CellValue::Int64(1),
            ],
        };
        let result = encode_primary_key_from_row(model.table_prefix, &short_row, &model);
        assert!(result.is_err());
        assert!(
            result.unwrap_err().contains("requires exactly 16 bytes"),
            "should mention exact width requirement"
        );

        // Too long (20 bytes for a 16-byte column)
        let long_row = KvRow {
            values: vec![
                CellValue::FixedSizeBinary(vec![0xCD; 20]),
                CellValue::Int64(2),
            ],
        };
        let result = encode_primary_key_from_row(model.table_prefix, &long_row, &model);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("requires exactly 16 bytes"));

        // Exact length (16 bytes) must succeed.
        let ok_row = KvRow {
            values: vec![
                CellValue::FixedSizeBinary(vec![0xEF; 16]),
                CellValue::Int64(3),
            ],
        };
        assert!(encode_primary_key_from_row(model.table_prefix, &ok_row, &model).is_ok());
    }

    #[test]
    fn fixed_size_binary_index_key_rejects_wrong_length() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("tag", DataType::FixedSizeBinary(8), false),
            ],
            vec!["id".to_string()],
            vec![IndexSpec::new("tag_idx", vec!["tag".to_string()]).unwrap()],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let specs = model.resolve_index_specs(&config.index_specs).unwrap();

        // Wrong length (4 bytes for an 8-byte column)
        let bad_row = KvRow {
            values: vec![
                CellValue::Int64(1),
                CellValue::FixedSizeBinary(vec![0x01; 4]),
            ],
        };
        let result = encode_secondary_index_key(model.table_prefix, &specs[0], &model, &bad_row);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("requires exactly 8 bytes"));

        // Correct length (8 bytes)
        let ok_row = KvRow {
            values: vec![
                CellValue::Int64(1),
                CellValue::FixedSizeBinary(vec![0x02; 8]),
            ],
        };
        assert!(encode_secondary_index_key(model.table_prefix, &specs[0], &model, &ok_row).is_ok());
    }

    #[test]
    fn decimal256_column_round_trip() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("balance", DataType::Decimal256(76, 0), false),
            ],
            vec!["id".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let big_val = i256::from(123456789012345i64);
        let row = KvRow {
            values: vec![CellValue::Int64(1), CellValue::Decimal256(big_val)],
        };
        let encoded = encode_base_row_value(&row, &model).unwrap();
        let pk = row
            .primary_key_values(&model)
            .into_iter()
            .cloned()
            .collect::<Vec<_>>();
        let decoded = decode_base_row(pk, &encoded, &model).unwrap();
        assert!(matches!(&decoded.values[1], CellValue::Decimal256(v) if *v == big_val));
    }

    #[test]
    fn float64_primary_key_rejected() {
        let config = KvTableConfig::new(
            0,
            vec![TableColumnConfig::new("id", DataType::Float64, false)],
            vec!["id".to_string()],
            vec![],
        );
        assert!(config.is_err());
    }

    #[test]
    fn i256_ordered_encoding_round_trip() {
        let values = [
            i256::from_i128(i128::MIN),
            i256::from(-1i64),
            i256::from(0i64),
            i256::from(1i64),
            i256::from_i128(i128::MAX),
        ];
        for v in values {
            assert_eq!(decode_i256_ordered(encode_i256_ordered(v)), v);
        }
        let encoded: Vec<[u8; 32]> = values.iter().map(|v| encode_i256_ordered(*v)).collect();
        for i in 0..encoded.len() - 1 {
            assert!(encoded[i] < encoded[i + 1]);
        }
    }

    #[test]
    fn uint64_primary_key_encode_decode() {
        let config = KvTableConfig::new(
            5,
            vec![
                TableColumnConfig::new("id", DataType::UInt64, false),
                TableColumnConfig::new("name", DataType::Utf8, false),
            ],
            vec!["id".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let pk = CellValue::UInt64(12345);
        let key = encode_primary_key(5, &[&pk], &model).expect("pk key encodes");
        let decoded = decode_primary_key(5, &key, &model).unwrap();
        assert!(matches!(&decoded[0], CellValue::UInt64(12345)));
    }

    #[test]
    fn utf8_primary_key_encode_decode() {
        let config = KvTableConfig::new(
            3,
            vec![
                TableColumnConfig::new("code", DataType::Utf8, false),
                TableColumnConfig::new("val", DataType::Int64, false),
            ],
            vec!["code".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let pk = CellValue::Utf8("HELLO".to_string());
        let key = encode_primary_key(3, &[&pk], &model).expect("pk key encodes");
        let decoded = decode_primary_key(3, &key, &model).unwrap();
        assert!(matches!(&decoded[0], CellValue::Utf8(v) if v == "HELLO"));
    }

    #[test]
    fn fixed_size_binary_primary_key_encode_decode() {
        let config = KvTableConfig::new(
            7,
            vec![
                TableColumnConfig::new("hash", DataType::FixedSizeBinary(16), false),
                TableColumnConfig::new("val", DataType::Int64, false),
            ],
            vec!["hash".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let data = vec![0xDE, 0xAD, 0xBE, 0xEF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let pk = CellValue::FixedSizeBinary(data.clone());
        let key = encode_primary_key(7, &[&pk], &model).expect("pk key encodes");
        let decoded = decode_primary_key(7, &key, &model).unwrap();
        assert!(matches!(&decoded[0], CellValue::FixedSizeBinary(v) if *v == data));
    }

    #[test]
    fn secondary_index_with_uint64_column() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("counter", DataType::UInt64, false),
            ],
            vec!["id".to_string()],
            vec![IndexSpec::new("counter_idx", vec!["counter".to_string()]).unwrap()],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let specs = model.resolve_index_specs(&config.index_specs).unwrap();
        let row = KvRow {
            values: vec![CellValue::Int64(1), CellValue::UInt64(999)],
        };
        let key = encode_secondary_index_key(model.table_prefix, &specs[0], &model, &row).unwrap();
        let decoded =
            decode_secondary_index_key(model.table_prefix, &specs[0], &model, &key).unwrap();
        let counter_idx = *model.columns_by_name.get("counter").unwrap();
        assert!(matches!(
            decoded.values.get(&counter_idx),
            Some(CellValue::UInt64(999))
        ));
        assert!(matches!(
            &decoded.primary_key_values[0],
            CellValue::Int64(1)
        ));
    }

    #[test]
    fn secondary_index_with_decimal256_column() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("big_val", DataType::Decimal256(76, 0), false),
            ],
            vec!["id".to_string()],
            vec![IndexSpec::new("big_idx", vec!["big_val".to_string()]).unwrap()],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let specs = model.resolve_index_specs(&config.index_specs).unwrap();
        let val = i256::from(42i64);
        let row = KvRow {
            values: vec![CellValue::Int64(1), CellValue::Decimal256(val)],
        };
        let key = encode_secondary_index_key(model.table_prefix, &specs[0], &model, &row).unwrap();
        let decoded =
            decode_secondary_index_key(model.table_prefix, &specs[0], &model, &key).unwrap();
        let big_idx = *model.columns_by_name.get("big_val").unwrap();
        assert!(matches!(
            decoded.values.get(&big_idx),
            Some(CellValue::Decimal256(v)) if *v == val
        ));
    }

    // -----------------------------------------------------------------------
    // Composite primary key tests
    // -----------------------------------------------------------------------

    #[test]
    fn composite_pk_config_accepted() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("entity", DataType::FixedSizeBinary(32), false),
                TableColumnConfig::new("version", DataType::UInt64, false),
                TableColumnConfig::new("data", DataType::Utf8, true),
            ],
            vec!["entity".to_string(), "version".to_string()],
            vec![],
        );
        assert!(config.is_ok());
        let c = config.unwrap();
        assert_eq!(c.primary_key_columns, vec!["entity", "version"]);
    }

    #[test]
    fn composite_pk_rejects_unsupported_type() {
        let result = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("entity", DataType::FixedSizeBinary(32), false),
                TableColumnConfig::new("score", DataType::Float64, false),
            ],
            vec!["entity".to_string(), "score".to_string()],
            vec![],
        );
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            err.contains("must be Int64") || err.contains("must be"),
            "expected PK type error, got: {err}"
        );
    }

    #[test]
    fn composite_pk_rejects_too_wide() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("big", DataType::FixedSizeBinary(60), false),
                TableColumnConfig::new("ver", DataType::UInt64, false),
            ],
            vec!["big".to_string(), "ver".to_string()],
            vec![],
        )
        .expect("variable-length keys should allow wider composite PKs");
        let model = TableModel::from_config(&config).expect("model");
        assert_eq!(model.primary_key_width, 68);
    }

    #[test]
    fn composite_pk_encode_decode_round_trip() {
        let config = KvTableConfig::new(
            1,
            vec![
                TableColumnConfig::new("entity", DataType::FixedSizeBinary(32), false),
                TableColumnConfig::new("version", DataType::UInt64, false),
                TableColumnConfig::new("title", DataType::Utf8, true),
            ],
            vec!["entity".to_string(), "version".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();

        let entity = vec![0xAA; 32];
        let pk_entity = CellValue::FixedSizeBinary(entity.clone());
        let pk_version = CellValue::UInt64(42);
        let key =
            encode_primary_key(1, &[&pk_entity, &pk_version], &model).expect("pk key encodes");

        let decoded = decode_primary_key(1, &key, &model).unwrap();
        assert_eq!(decoded.len(), 2);
        assert!(matches!(&decoded[0], CellValue::FixedSizeBinary(v) if *v == entity));
        assert!(matches!(&decoded[1], CellValue::UInt64(42)));
    }

    #[test]
    fn composite_pk_version_sort_order() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("entity", DataType::FixedSizeBinary(32), false),
                TableColumnConfig::new("version", DataType::UInt64, false),
            ],
            vec!["entity".to_string(), "version".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();

        let entity = vec![0xBB; 32];
        let pk_entity = CellValue::FixedSizeBinary(entity);

        let key_v1 = encode_primary_key(0, &[&pk_entity, &CellValue::UInt64(1)], &model)
            .expect("pk key encodes");
        let key_v10 = encode_primary_key(0, &[&pk_entity, &CellValue::UInt64(10)], &model)
            .expect("pk key encodes");
        let key_v100 = encode_primary_key(0, &[&pk_entity, &CellValue::UInt64(100)], &model)
            .expect("pk key encodes");

        // Versions must sort numerically (big-endian U64)
        assert!(key_v1 < key_v10);
        assert!(key_v10 < key_v100);
    }

    #[test]
    fn composite_pk_value_excludes_all_pk_columns() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("entity", DataType::FixedSizeBinary(16), false),
                TableColumnConfig::new("version", DataType::UInt64, false),
                TableColumnConfig::new("data", DataType::Utf8, true),
            ],
            vec!["entity".to_string(), "version".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();

        let row = KvRow {
            values: vec![
                CellValue::FixedSizeBinary(vec![0xCC; 16]),
                CellValue::UInt64(7),
                CellValue::Utf8("hello".to_string()),
            ],
        };
        let encoded = encode_base_row_value(&row, &model).unwrap();
        // Both PK columns should be None in stored value
        let decoded = decode_base_row(
            vec![
                CellValue::FixedSizeBinary(vec![0xCC; 16]),
                CellValue::UInt64(7),
            ],
            &encoded,
            &model,
        )
        .unwrap();
        assert!(matches!(&decoded.values[0], CellValue::FixedSizeBinary(v) if v.len() == 16));
        assert!(matches!(&decoded.values[1], CellValue::UInt64(7)));
        assert!(matches!(&decoded.values[2], CellValue::Utf8(v) if v == "hello"));
    }

    #[test]
    fn composite_pk_secondary_index_appends_all_pk_columns() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("entity", DataType::FixedSizeBinary(16), false),
                TableColumnConfig::new("version", DataType::UInt64, false),
                TableColumnConfig::new("tag", DataType::Int64, false),
            ],
            vec!["entity".to_string(), "version".to_string()],
            vec![IndexSpec::new("tag_idx", vec!["tag".to_string()]).unwrap()],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let specs = model.resolve_index_specs(&config.index_specs).unwrap();

        let entity_data = vec![0xDD; 16];
        let row = KvRow {
            values: vec![
                CellValue::FixedSizeBinary(entity_data.clone()),
                CellValue::UInt64(99),
                CellValue::Int64(42),
            ],
        };
        let key = encode_secondary_index_key(model.table_prefix, &specs[0], &model, &row).unwrap();
        let decoded =
            decode_secondary_index_key(model.table_prefix, &specs[0], &model, &key).unwrap();

        assert_eq!(decoded.primary_key_values.len(), 2);
        assert!(matches!(
            &decoded.primary_key_values[0],
            CellValue::FixedSizeBinary(v) if *v == entity_data
        ));
        assert!(matches!(
            &decoded.primary_key_values[1],
            CellValue::UInt64(99)
        ));
        let tag_idx = *model.columns_by_name.get("tag").unwrap();
        assert!(matches!(
            decoded.values.get(&tag_idx),
            Some(CellValue::Int64(42))
        ));
    }

    #[test]
    fn versioned_table_convenience() {
        let client = StoreClient::new("http://localhost:8080");
        let schema = KvSchema::new(client.unprefixed())
            .versioned_table(
                "documents",
                vec![
                    TableColumnConfig::new("doc_id", DataType::FixedSizeBinary(32), false),
                    TableColumnConfig::new("version", DataType::UInt64, false),
                    TableColumnConfig::new("title", DataType::Utf8, false),
                ],
                "doc_id",
                "version",
                vec![],
            )
            .unwrap();
        assert_eq!(schema.table_count(), 1);
    }

    #[test]
    fn versioned_table_rejects_invalid_version_columns() {
        let versioned = |version_type: DataType, entity: &str, version: &str| {
            KvSchema::new(StoreClient::new("http://localhost:8080").unprefixed()).versioned_table(
                "documents",
                vec![
                    TableColumnConfig::new("doc_id", DataType::UInt64, false),
                    TableColumnConfig::new("version", version_type, false),
                ],
                entity,
                version,
                vec![],
            )
        };

        let err = versioned(DataType::Int64, "doc_id", "version")
            .err()
            .expect("Int64 version must be rejected");
        assert!(
            matches!(&err, DataFusionError::Plan(msg) if msg.contains("UInt64 version")),
            "{err}"
        );
        let err = versioned(DataType::UInt64, "doc_id", "doc_id")
            .err()
            .expect("entity reused as version must be rejected");
        assert!(
            matches!(&err, DataFusionError::Plan(msg) if msg.contains("distinct")),
            "{err}"
        );
    }

    #[test]
    fn single_column_pk_backward_compat() {
        // Ensure single-column PK still works identically
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("name", DataType::Utf8, true),
            ],
            vec!["id".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        assert_eq!(model.primary_key_indices.len(), 1);
        assert_eq!(model.primary_key_indices[0], 0);
        assert_eq!(model.primary_key_width, 8);

        let pk = CellValue::Int64(42);
        let key = encode_primary_key(0, &[&pk], &model).expect("pk key encodes");
        let decoded = decode_primary_key(0, &key, &model).unwrap();
        assert_eq!(decoded.len(), 1);
        assert!(matches!(&decoded[0], CellValue::Int64(42)));
    }

    #[test]
    fn partial_prefix_upper_bound_fills_trailing_pk_bytes() {
        // Regression: encode_primary_key_bound with partial prefix must
        // fill 0xFF from the end of the encoded prefix, not from the
        // end of the full PK width. Otherwise trailing PK column bytes
        // stay 0x00, producing an end key that's too low.
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("entity", DataType::FixedSizeBinary(16), false),
                TableColumnConfig::new("version", DataType::UInt64, false),
            ],
            vec!["entity".to_string(), "version".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        assert_eq!(model.primary_key_width, 24); // 16 + 8

        let entity = CellValue::FixedSizeBinary(vec![0xAA; 16]);
        // Partial prefix: only entity, no version
        let upper =
            encode_primary_key_bound(0, &[&entity], &model, true).expect("pk bound encodes");

        // Entity bytes must be encoded
        assert_eq!(primary_payload(&model, &upper, 0, 16), vec![0xAA; 16]);
        // Version bytes (8 bytes after entity) MUST be 0xFF, not 0x00
        assert_eq!(
            primary_payload(&model, &upper, 16, 8),
            vec![0xFF; 8],
            "trailing PK column (version) must be 0xFF for upper bound"
        );
        // Everything after PK region also 0xFF
        assert!(primary_payload(
            &model,
            &upper,
            24,
            model.primary_key_prefix.max_payload_len() - 24
        )
        .iter()
        .all(|&b| b == 0xFF));

        // Lower bound: exactly the encoded prefix
        let lower =
            encode_primary_key_bound(0, &[&entity], &model, false).expect("pk bound encodes");
        assert_eq!(primary_payload(&model, &lower, 0, 16), vec![0xAA; 16]);
        assert_eq!(
            lower,
            model
                .primary_key_prefix
                .encode(&[0xAA; 16])
                .expect("encode entity prefix"),
            "lower bound must be exactly the encoded prefix"
        );
    }

    // -----------------------------------------------------------------------
    // Composite PK filter pushdown tests
    // -----------------------------------------------------------------------

    #[test]
    fn composite_pk_range_pushdown_entity_eq_version_lte() {
        // PK = (entity: FixedSizeBinary(16), version: UInt64)
        // Query: entity = X'CC..CC' AND version <= 42
        // Should produce a TIGHT range, not a full table scan.
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("entity", DataType::FixedSizeBinary(16), false),
                TableColumnConfig::new("version", DataType::UInt64, false),
                TableColumnConfig::new("data", DataType::Utf8, true),
            ],
            vec!["entity".to_string(), "version".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();

        // Simulate predicate: entity = X'CC..CC' AND version <= 42
        let mut pred = QueryPredicate::default();
        pred.constraints
            .insert(0, PredicateConstraint::FixedSizeBinaryEq(vec![0xCC; 16]));
        pred.constraints.insert(
            1,
            PredicateConstraint::UInt64Range {
                min: None,
                max: Some(42),
            },
        );

        let ranges = pred
            .primary_key_ranges(&model, exoware_sdk::keys::MAX_KEY_LEN)
            .unwrap();
        assert_eq!(ranges.len(), 1, "should produce exactly one range");

        let range = &ranges[0];

        // The start key should encode entity=CC..CC, version=0
        let expected_start = encode_primary_key(
            0,
            &[
                &CellValue::FixedSizeBinary(vec![0xCC; 16]),
                &CellValue::UInt64(0),
            ],
            &model,
        )
        .expect("pk key encodes");
        assert_eq!(
            range.start, expected_start,
            "start should be entity=CC..CC, version=0"
        );

        // The end key should encode entity=CC..CC, version=42, then 0xFF tail
        let expected_end_prefix = encode_primary_key(
            0,
            &[
                &CellValue::FixedSizeBinary(vec![0xCC; 16]),
                &CellValue::UInt64(42),
            ],
            &model,
        )
        .expect("pk key encodes");
        // The end key has 0xFF-filled tail after the PK portion
        assert_eq!(
            primary_payload(&model, &range.end, 0, model.primary_key_width),
            primary_payload(&model, &expected_end_prefix, 0, model.primary_key_width),
            "end prefix should be entity=CC..CC, version=42"
        );
        // Trailing bytes after PK should be 0xFF
        assert!(
            primary_payload(
                &model,
                &range.end,
                model.primary_key_width,
                model.primary_key_prefix.max_payload_len() - model.primary_key_width
            )
            .iter()
            .all(|&b| b == 0xFF),
            "end trailing bytes should be 0xFF"
        );

        // Crucially, the range must NOT be a full table scan
        let full_range = primary_key_prefix_range(0);
        assert_ne!(
            range.start, full_range.start,
            "range must not be a full table scan"
        );
    }

    #[test]
    fn composite_pk_range_pushdown_entity_eq_only() {
        // PK = (entity: FixedSizeBinary(16), version: UInt64)
        // Query: entity = X'DD..DD' (no version constraint)
        // Should still produce a tight entity-prefix range.
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("entity", DataType::FixedSizeBinary(16), false),
                TableColumnConfig::new("version", DataType::UInt64, false),
            ],
            vec!["entity".to_string(), "version".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();

        let mut pred = QueryPredicate::default();
        pred.constraints
            .insert(0, PredicateConstraint::FixedSizeBinaryEq(vec![0xDD; 16]));

        let ranges = pred
            .primary_key_ranges(&model, exoware_sdk::keys::MAX_KEY_LEN)
            .unwrap();
        assert_eq!(ranges.len(), 1);

        let range = &ranges[0];
        // Start should have entity=DD..DD, version=0x00..00
        assert_eq!(primary_payload(&model, &range.start, 0, 16), vec![0xDD; 16]);
        // End should have entity=DD..DD, then 0xFF for version + tail
        assert_eq!(primary_payload(&model, &range.end, 0, 16), vec![0xDD; 16]);
        assert!(
            primary_payload(
                &model,
                &range.end,
                16,
                model.primary_key_prefix.max_payload_len() - 16
            )
            .iter()
            .all(|&b| b == 0xFF),
            "after entity bytes, everything should be 0xFF"
        );
    }

    #[test]
    fn fixed_size_binary_eq_constraint_extracted() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("entity", DataType::FixedSizeBinary(16), false),
                TableColumnConfig::new("version", DataType::UInt64, false),
            ],
            vec!["entity".to_string(), "version".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();

        // Build an equality expression: entity = X'AA..AA'
        let entity_literal =
            Expr::Literal(ScalarValue::FixedSizeBinary(16, Some(vec![0xAA; 16])), None);
        let filter = col("entity").eq(entity_literal);

        assert!(
            QueryPredicate::supports_filter(&filter, &model),
            "FixedSizeBinary equality should be supported"
        );

        let pred = QueryPredicate::from_filters(&[filter], &model);
        assert!(
            matches!(
                pred.constraints.get(&0),
                Some(PredicateConstraint::FixedSizeBinaryEq(v)) if *v == vec![0xAA; 16]
            ),
            "should extract FixedSizeBinaryEq constraint"
        );
    }

    #[test]
    fn uint64_range_constraint_extracted() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("version", DataType::UInt64, false),
                TableColumnConfig::new("data", DataType::Utf8, true),
            ],
            vec!["version".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();

        let filter = col("version").lt_eq(Expr::Literal(ScalarValue::UInt64(Some(42)), None));

        assert!(
            QueryPredicate::supports_filter(&filter, &model),
            "UInt64 range should be supported"
        );

        let pred = QueryPredicate::from_filters(&[filter], &model);
        assert!(
            matches!(
                pred.constraints.get(&0),
                Some(PredicateConstraint::UInt64Range {
                    min: None,
                    max: Some(42)
                })
            ),
            "should extract UInt64Range with max=42"
        );
    }

    #[test]
    fn uint64_range_constraint_supports_values_above_i64_max() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("version", DataType::UInt64, false),
                TableColumnConfig::new("data", DataType::Utf8, true),
            ],
            vec!["version".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();

        let threshold = (1u64 << 63) + 5;
        let filter =
            col("version").gt_eq(Expr::Literal(ScalarValue::UInt64(Some(threshold)), None));

        assert!(QueryPredicate::supports_filter(&filter, &model));

        let pred = QueryPredicate::from_filters(&[filter], &model);
        assert!(matches!(
            pred.constraints.get(&0),
            Some(PredicateConstraint::UInt64Range {
                min: Some(v),
                max: None
            }) if *v == threshold
        ));
    }

    #[test]
    fn unsupported_uint64_comparison_does_not_force_contradiction() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("version", DataType::UInt64, false),
                TableColumnConfig::new("data", DataType::Utf8, true),
            ],
            vec!["version".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();

        let unsupported = col("version").gt(Expr::Literal(ScalarValue::Int64(Some(-1)), None));

        assert!(
            !QueryPredicate::supports_filter(&unsupported, &model),
            "negative Int64 literal on UInt64 column should not be pushdown-supported"
        );

        let pred = QueryPredicate::from_filters(&[unsupported], &model);
        assert!(
            !pred.contradiction,
            "unsupported filter must not collapse scan to empty result"
        );
        assert!(
            pred.constraints.is_empty(),
            "unsupported filter must not contribute pushed constraints"
        );
    }

    #[test]
    fn unsupported_uint64_comparison_in_and_keeps_supported_sibling() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("version", DataType::UInt64, false),
                TableColumnConfig::new("data", DataType::Utf8, true),
            ],
            vec!["version".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();

        let supported = col("version").gt_eq(Expr::Literal(ScalarValue::UInt64(Some(10)), None));
        let unsupported = col("version").gt(Expr::Literal(ScalarValue::Int64(Some(-1)), None));
        let filter = supported.and(unsupported);

        for filter in [filter.clone(), filter.alias("predicate")] {
            assert!(
                !QueryPredicate::supports_filter(&filter, &model),
                "mixed AND should not be marked fully pushdown-supported"
            );

            let pred = QueryPredicate::from_filters(&[filter], &model);
            assert!(!pred.contradiction);
            assert!(matches!(
                pred.constraints.get(&0),
                Some(PredicateConstraint::UInt64Range {
                    min: Some(10),
                    max: None
                })
            ));
        }
    }

    #[test]
    fn uint64_in_list_pushdown() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("version", DataType::UInt64, false),
                TableColumnConfig::new("data", DataType::Utf8, true),
            ],
            vec!["version".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();

        let filter = in_list(
            col("version"),
            vec![
                Expr::Literal(ScalarValue::UInt64(Some(1)), None),
                Expr::Literal(ScalarValue::UInt64(Some(5)), None),
                Expr::Literal(ScalarValue::UInt64(Some(10)), None),
            ],
            false,
        );

        assert!(QueryPredicate::supports_filter(&filter, &model));
        let pred = QueryPredicate::from_filters(&[filter], &model);
        assert!(
            matches!(pred.constraints.get(&0), Some(PredicateConstraint::UInt64In(v)) if v.len() == 3),
            "should extract UInt64In with 3 values"
        );
    }

    #[test]
    fn uint64_in_list_pushdown_supports_values_above_i64_max() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("version", DataType::UInt64, false),
                TableColumnConfig::new("data", DataType::Utf8, true),
            ],
            vec!["version".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();

        let huge = 1u64 << 63;
        let filter = in_list(
            col("version"),
            vec![
                Expr::Literal(ScalarValue::UInt64(Some(1)), None),
                Expr::Literal(ScalarValue::UInt64(Some(huge)), None),
            ],
            false,
        );

        assert!(QueryPredicate::supports_filter(&filter, &model));
        let pred = QueryPredicate::from_filters(&[filter], &model);
        assert!(matches!(
            pred.constraints.get(&0),
            Some(PredicateConstraint::UInt64In(v)) if v.contains(&huge) && v.len() == 2
        ));
    }

    #[test]
    fn fixed_size_binary_in_list_pushdown() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("entity", DataType::FixedSizeBinary(16), false),
                TableColumnConfig::new("data", DataType::Utf8, true),
            ],
            vec!["entity".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();

        let filter = in_list(
            col("entity"),
            vec![
                Expr::Literal(ScalarValue::FixedSizeBinary(16, Some(vec![0xAA; 16])), None),
                Expr::Literal(ScalarValue::FixedSizeBinary(16, Some(vec![0xBB; 16])), None),
            ],
            false,
        );

        assert!(QueryPredicate::supports_filter(&filter, &model));
        let pred = QueryPredicate::from_filters(&[filter], &model);
        assert!(
            matches!(
                pred.constraints.get(&0),
                Some(PredicateConstraint::FixedSizeBinaryIn(v)) if v.len() == 2
            ),
            "should extract FixedSizeBinaryIn with 2 values"
        );

        // Verify range generation produces 2 ranges (one per entity)
        let ranges = pred
            .primary_key_ranges(&model, exoware_sdk::keys::MAX_KEY_LEN)
            .unwrap();
        assert_eq!(ranges.len(), 2, "should produce one range per entity");
    }

    #[test]
    fn decimal256_range_pushdown() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("big_val", DataType::Decimal256(76, 0), false),
            ],
            vec!["id".to_string()],
            vec![IndexSpec::new("big_idx", vec!["big_val".to_string()]).unwrap()],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();

        let filter = col("big_val").gt_eq(Expr::Literal(
            ScalarValue::Decimal256(Some(i256::from(100i64)), 76, 0),
            None,
        ));

        assert!(
            QueryPredicate::supports_filter(&filter, &model),
            "Decimal256 range should be supported"
        );

        let pred = QueryPredicate::from_filters(&[filter], &model);
        let big_idx = *model.columns_by_name.get("big_val").unwrap();
        assert!(
            matches!(
                pred.constraints.get(&big_idx),
                Some(PredicateConstraint::Decimal256Range {
                    min: Some(_),
                    max: None
                })
            ),
            "should extract Decimal256Range with min=100, no max"
        );

        // Verify constraint matching
        let val_in = CellValue::Decimal256(i256::from(200i64));
        let val_out = CellValue::Decimal256(i256::from(50i64));
        let constraint = pred.constraints.get(&big_idx).unwrap();
        assert!(matches_constraint(&val_in, constraint));
        assert!(!matches_constraint(&val_out, constraint));
    }

    #[test]
    fn uint64_constraint_matching_does_not_wrap_large_values() {
        let gt_zero = PredicateConstraint::UInt64Range {
            min: Some(1),
            max: None,
        };
        assert!(matches_constraint(&CellValue::UInt64(1u64 << 63), &gt_zero));
        assert!(!matches_constraint(&CellValue::UInt64(0), &gt_zero));

        let in_list = PredicateConstraint::UInt64In(vec![1, 2, 3]);
        assert!(matches_constraint(&CellValue::UInt64(2), &in_list));
        assert!(!matches_constraint(
            &CellValue::UInt64(1u64 << 63),
            &in_list
        ));
    }

    #[test]
    fn uint64_empty_range_produces_no_pk_ranges() {
        let config = KvTableConfig::new(
            0,
            vec![TableColumnConfig::new("version", DataType::UInt64, false)],
            vec!["version".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let mut pred = QueryPredicate::default();
        pred.constraints.insert(
            0,
            PredicateConstraint::UInt64Range {
                min: Some(10),
                max: Some(9),
            },
        );

        let ranges = pred
            .primary_key_ranges(&model, exoware_sdk::keys::MAX_KEY_LEN)
            .unwrap();
        assert!(ranges.is_empty());
    }

    #[test]
    fn utf8_primary_key_encoding_supports_unicode_and_long_values() {
        let config = KvTableConfig::new(
            0,
            vec![TableColumnConfig::new("id", DataType::Utf8, false)],
            vec!["id".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();

        let row_non_ascii = KvRow {
            values: vec![CellValue::Utf8("naive-cafe-e9".replace("e9", "\u{00E9}"))],
        };
        let key_non_ascii = encode_primary_key_from_row(model.table_prefix, &row_non_ascii, &model)
            .expect("non-ascii PK should encode");
        let decoded_non_ascii = decode_primary_key(model.table_prefix, &key_non_ascii, &model)
            .expect("non-ascii PK should decode");
        assert!(matches!(
            decoded_non_ascii.as_slice(),
            [CellValue::Utf8(value)] if value == "naive-cafe-\u{00E9}"
        ));

        let row_too_long = KvRow {
            values: vec![CellValue::Utf8("abcdefghijklmnopq".to_string())],
        };
        let key_too_long = encode_primary_key_from_row(model.table_prefix, &row_too_long, &model)
            .expect("long UTF-8 PK should encode");
        let decoded_too_long = decode_primary_key(model.table_prefix, &key_too_long, &model)
            .expect("long UTF-8 PK should decode");
        assert!(matches!(
            decoded_too_long.as_slice(),
            [CellValue::Utf8(value)] if value == "abcdefghijklmnopq"
        ));
    }

    #[test]
    fn utf8_primary_key_encodes_at_max_key_payload_and_rejects_overflow() {
        let config = KvTableConfig::new(
            0,
            vec![TableColumnConfig::new("id", DataType::Utf8, false)],
            vec!["id".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let max_payload = model.primary_key_prefix.max_payload_len();
        let max_value = "a".repeat(max_payload - 1);
        let overflow_value = "a".repeat(max_payload);

        let key = encode_primary_key_from_row(
            model.table_prefix,
            &KvRow {
                values: vec![CellValue::Utf8(max_value.clone())],
            },
            &model,
        )
        .expect("max-length UTF-8 PK should encode");
        assert_eq!(key.len(), exoware_sdk::keys::MAX_KEY_LEN);
        let decoded = decode_primary_key(model.table_prefix, &key, &model)
            .expect("max-length PK should decode");
        assert!(matches!(
            decoded.as_slice(),
            [CellValue::Utf8(value)] if value == &max_value
        ));

        let err = encode_primary_key_from_row(
            model.table_prefix,
            &KvRow {
                values: vec![CellValue::Utf8(overflow_value)],
            },
            &model,
        )
        .expect_err("UTF-8 PK exceeding key payload should be rejected");
        assert!(err.contains("failed to encode primary key: key length 255 exceeds max 254"));
    }

    #[test]
    fn utf8_primary_key_round_trips_embedded_nul() {
        let config = KvTableConfig::new(
            0,
            vec![TableColumnConfig::new("id", DataType::Utf8, false)],
            vec!["id".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let row = KvRow {
            values: vec![CellValue::Utf8("AB\0CD".to_string())],
        };

        let key = encode_primary_key_from_row(model.table_prefix, &row, &model)
            .expect("embedded NUL in key text must encode");
        let decoded =
            decode_primary_key(model.table_prefix, &key, &model).expect("embedded NUL must decode");
        assert!(matches!(
            decoded.as_slice(),
            [CellValue::Utf8(value)] if value == "AB\0CD"
        ));
    }

    #[test]
    fn utf8_index_key_round_trips_embedded_nul() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("tag", DataType::Utf8, false),
            ],
            vec!["id".to_string()],
            vec![IndexSpec::new("tag_idx", vec!["tag".to_string()]).unwrap()],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let specs = model.resolve_index_specs(&config.index_specs).unwrap();
        let row = KvRow {
            values: vec![CellValue::Int64(1), CellValue::Utf8("AB\0CD".to_string())],
        };

        let key = encode_secondary_index_key(model.table_prefix, &specs[0], &model, &row)
            .expect("embedded NUL in index key text must encode");
        let decoded = decode_secondary_index_key(model.table_prefix, &specs[0], &model, &key)
            .expect("embedded NUL index key must decode");
        assert!(matches!(
            decoded.values.get(&1),
            Some(CellValue::Utf8(value)) if value == "AB\0CD"
        ));
    }

    #[test]
    fn secondary_index_with_long_utf8_primary_key_encodes_at_max_payload_and_rejects_overflow() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Utf8, false),
                TableColumnConfig::new("tag", DataType::Utf8, false),
            ],
            vec!["id".to_string()],
            vec![IndexSpec::new("tag_idx", vec!["tag".to_string()]).unwrap()],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let specs = model.resolve_index_specs(&config.index_specs).unwrap();
        let spec = &specs[0];
        let max_payload = spec.prefix.max_payload_len();
        let max_tag = "t".to_string();
        let max_id = "i".repeat(max_payload - encode_string_variable(&max_tag).unwrap().len() - 1);
        let overflow_id = format!("{max_id}x");

        let key = encode_secondary_index_key(
            model.table_prefix,
            spec,
            &model,
            &KvRow {
                values: vec![
                    CellValue::Utf8(max_id.clone()),
                    CellValue::Utf8(max_tag.clone()),
                ],
            },
        )
        .expect("secondary key at max payload should encode");
        assert_eq!(key.len(), exoware_sdk::keys::MAX_KEY_LEN);
        let decoded =
            decode_secondary_index_key(model.table_prefix, spec, &model, &key).expect("decode");
        assert!(matches!(
            decoded.values.get(&1),
            Some(CellValue::Utf8(value)) if value == &max_tag
        ));
        assert!(matches!(
            decoded.primary_key_values.as_slice(),
            [CellValue::Utf8(value)] if value == &max_id
        ));

        let err = encode_secondary_index_key(
            model.table_prefix,
            spec,
            &model,
            &KvRow {
                values: vec![CellValue::Utf8(overflow_id), CellValue::Utf8(max_tag)],
            },
        )
        .expect_err("secondary key exceeding max payload should be rejected");
        assert!(
            err.contains("failed to encode index 'tag_idx' key: key length 255 exceeds max 254")
        );
    }

    #[test]
    fn secondary_index_from_parts_with_long_utf8_primary_key_rejects_overflow() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Utf8, false),
                TableColumnConfig::new("tag", DataType::Utf8, false),
            ],
            vec!["id".to_string()],
            vec![IndexSpec::new("tag_idx", vec!["tag".to_string()]).unwrap()],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let specs = model.resolve_index_specs(&config.index_specs).unwrap();
        let spec = &specs[0];
        let max_payload = spec.prefix.max_payload_len();
        let max_tag = "t".to_string();
        let max_id = "i".repeat(max_payload - encode_string_variable(&max_tag).unwrap().len() - 1);
        let overflow_id = format!("{max_id}x");
        let max_row = KvRow {
            values: vec![CellValue::Utf8(max_id.clone()), CellValue::Utf8(max_tag)],
        };
        let encoded_row = encode_base_row_value(&max_row, &model).expect("encode row");
        let archived = decode_stored_row(&encoded_row).expect("archive row");

        let key = encode_secondary_index_key_from_parts(
            model.table_prefix,
            spec,
            &model,
            &[CellValue::Utf8(max_id)],
            &archived,
        )
        .expect("backfill path should encode max payload");
        assert_eq!(key.len(), exoware_sdk::keys::MAX_KEY_LEN);

        let err = encode_secondary_index_key_from_parts(
            model.table_prefix,
            spec,
            &model,
            &[CellValue::Utf8(overflow_id)],
            &archived,
        )
        .expect_err("backfill path overflow should be rejected");
        assert!(err
            .to_string()
            .contains("failed to encode index 'tag_idx' key: key length 255 exceeds max 254"));
    }

    #[test]
    fn primary_key_type_mismatch_returns_error_instead_of_panicking() {
        let config = KvTableConfig::new(
            0,
            vec![TableColumnConfig::new("id", DataType::UInt64, false)],
            vec!["id".to_string()],
            vec![],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let row = KvRow {
            values: vec![CellValue::Int64(7)],
        };

        let err = encode_primary_key_from_row(model.table_prefix, &row, &model)
            .expect_err("mismatched PK type should return an error");
        assert!(err.contains("type mismatch while encoding key value"));
    }

    #[test]
    fn choose_index_plan_uses_fixed_size_binary_leading_constraint() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("entity", DataType::FixedSizeBinary(16), false),
            ],
            vec!["id".to_string()],
            vec![IndexSpec::new("entity_idx", vec!["entity".to_string()]).unwrap()],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let specs = model.resolve_index_specs(&config.index_specs).unwrap();

        let filter = col("entity").eq(Expr::Literal(
            ScalarValue::FixedSizeBinary(16, Some(vec![0xAB; 16])),
            None,
        ));
        let pred = QueryPredicate::from_filters(&[filter], &model);
        let access_plan = ScanAccessPlan::new(&model, &Some(vec![]), &pred);
        let plan = pred
            .choose_index_plan(&model, &specs, &access_plan, exoware_sdk::keys::MAX_KEY_LEN)
            .expect("fixed-size-binary equality should choose an index");

        assert_eq!(plan.constrained_prefix_len, 1);
        assert_eq!(plan.ranges.len(), 1);
        let range = &plan.ranges[0];
        assert_eq!(
            index_payload(&specs[0], &range.start, 0, 16),
            vec![0xAB; 16]
        );
        assert_eq!(index_payload(&specs[0], &range.end, 0, 16), vec![0xAB; 16]);
    }

    #[test]
    fn choose_index_plan_uses_decimal256_leading_constraint() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("big_val", DataType::Decimal256(76, 0), false),
            ],
            vec!["id".to_string()],
            vec![IndexSpec::new("big_idx", vec!["big_val".to_string()]).unwrap()],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let specs = model.resolve_index_specs(&config.index_specs).unwrap();

        let filter = col("big_val").gt_eq(Expr::Literal(
            ScalarValue::Decimal256(Some(i256::from(100i64)), 76, 0),
            None,
        ));
        let pred = QueryPredicate::from_filters(&[filter], &model);
        let access_plan = ScanAccessPlan::new(&model, &Some(vec![]), &pred);
        let plan = pred
            .choose_index_plan(&model, &specs, &access_plan, exoware_sdk::keys::MAX_KEY_LEN)
            .expect("decimal256 range should choose an index");

        assert_eq!(plan.constrained_prefix_len, 1);
        assert_eq!(plan.ranges.len(), 1);
        let range = &plan.ranges[0];
        assert_eq!(
            index_payload(&specs[0], &range.start, 0, 32),
            encode_i256_ordered(i256::from(100i64)).to_vec()
        );
    }

    #[tokio::test]
    async fn backfill_added_indexes_writes_entries_for_existing_rows() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state.clone()).await;
        let client = StoreClient::new(&base_url);

        let seed_schema = KvSchema::new(client.unprefixed())
            .table(
                "orders",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("status", DataType::Utf8, false),
                    TableColumnConfig::new("amount_cents", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![],
            )
            .expect("seed schema");
        let mut writer = seed_schema.batch_writer();
        for i in 0..6i64 {
            writer
                .insert(
                    "orders",
                    vec![
                        CellValue::Int64(i),
                        CellValue::Utf8(if i % 2 == 0 { "open" } else { "closed" }.to_string()),
                        CellValue::Int64(i * 10),
                    ],
                )
                .expect("seed row");
        }
        writer.flush().await.expect("seed flush");

        {
            let guard = state.kv.lock().expect("kv mutex poisoned");
            let base_rows = guard
                .keys()
                .filter(|key| matches_primary_key(0, key))
                .count();
            let index_rows = guard
                .keys()
                .filter(|key| matches_secondary_index_key(0, 1, key))
                .count();
            assert_eq!(base_rows, 6);
            assert_eq!(index_rows, 0);
        }

        let backfill_schema = KvSchema::new(client.unprefixed())
            .table(
                "orders",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("status", DataType::Utf8, false),
                    TableColumnConfig::new("amount_cents", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![IndexSpec::new("status_idx", vec!["status".to_string()])
                    .expect("valid index")
                    .with_cover_columns(vec!["amount_cents".to_string()])],
            )
            .expect("backfill schema");
        let report = backfill_schema
            .backfill_added_indexes_with_options(
                "orders",
                &[],
                IndexBackfillOptions {
                    row_batch_size: NonZeroUsize::new(2).unwrap(),
                    start_cursor: None,
                },
            )
            .await
            .expect("backfill should succeed");
        assert_eq!(report.scanned_rows, 6);
        assert_eq!(report.indexes_backfilled, 1);
        assert_eq!(report.index_entries_written, 6);

        {
            let guard = state.kv.lock().expect("kv mutex poisoned");
            let index_rows = guard
                .keys()
                .filter(|key| matches_secondary_index_key(0, 1, key))
                .count();
            assert_eq!(index_rows, 6);
            let (_, sample_value) = guard
                .iter()
                .find(|(key, _)| matches_secondary_index_key(0, 1, key))
                .expect("backfill should create index entry");
            let archived = decode_stored_row(sample_value.as_ref())
                .expect("covering value must be valid codec");
            assert_eq!(archived.values.len(), 3);
        }

        let _ = shutdown_tx.send(());
    }

    /// Backfill builds index entries from stored rows with its own encoders,
    /// separate from the insert path. Both must write the same bytes, or a
    /// backfilled index returns different rows than one maintained on insert.
    #[tokio::test]
    async fn backfilled_index_entries_match_inserted_ones() {
        fn columns() -> Vec<TableColumnConfig> {
            let list = DataType::List(Arc::new(Field::new("item", DataType::Int64, true)));
            vec![
                TableColumnConfig::new("id", DataType::Utf8, false),
                TableColumnConfig::new("seq", DataType::Int64, false),
                TableColumnConfig::new("status", DataType::Utf8, false),
                TableColumnConfig::new("amount", DataType::Float64, false),
                TableColumnConfig::new("flag", DataType::Boolean, false),
                TableColumnConfig::new("day", DataType::Date32, false),
                TableColumnConfig::new("at", DataType::Date64, false),
                TableColumnConfig::new(
                    "ts",
                    DataType::Timestamp(TimeUnit::Microsecond, None),
                    false,
                ),
                TableColumnConfig::new("price", DataType::Decimal128(20, 2), false),
                TableColumnConfig::new("big", DataType::Decimal256(40, 0), false),
                TableColumnConfig::new("tag", DataType::FixedSizeBinary(2), false),
                TableColumnConfig::new("qty", DataType::UInt64, false),
                TableColumnConfig::new("note", DataType::Utf8, true),
                TableColumnConfig::new("body", DataType::Binary, true),
                TableColumnConfig::new("scores", list, true),
            ]
        }
        fn indexes() -> Vec<IndexSpec> {
            let names = |cols: &[&str]| cols.iter().map(|c| c.to_string()).collect();
            vec![
                IndexSpec::lexicographic(
                    "wide",
                    names(&[
                        "status", "flag", "day", "at", "ts", "price", "big", "tag", "qty", "amount",
                    ]),
                )
                .unwrap()
                .with_cover_columns(names(&["note", "body", "scores"])),
                IndexSpec::z_order("z", names(&["qty", "day"])).unwrap(),
                IndexSpec::lexicographic("by_seq", names(&["seq"]))
                    .unwrap()
                    .with_cover_columns(names(&["note"])),
            ]
        }
        fn row(i: i64) -> Vec<CellValue> {
            let odd = i % 2 == 1;
            vec![
                CellValue::Utf8(format!("a\0b\u{1}é{i}")),
                CellValue::Int64(if odd { i64::MIN + i } else { i64::MAX - i }),
                CellValue::Utf8(if odd {
                    String::new()
                } else {
                    format!("open{i}")
                }),
                CellValue::Float64(if odd { -0.0 } else { -1.5 * i as f64 }),
                CellValue::Boolean(odd),
                CellValue::Date32(-3 + i as i32),
                CellValue::Date64(1_700_000_000_000 - i),
                CellValue::Timestamp(-1 - i),
                CellValue::Decimal128(-12_345 * i as i128),
                CellValue::Decimal256(i256::from_i128(7 - i as i128)),
                CellValue::FixedSizeBinary(vec![0xFF, i as u8]),
                CellValue::UInt64(if odd { u64::MAX } else { i as u64 }),
                if odd {
                    CellValue::Null
                } else {
                    CellValue::Utf8(format!("hi\u{ff}{i}"))
                },
                if odd {
                    CellValue::Null
                } else {
                    CellValue::Binary(vec![0, 1, 0xFF, i as u8])
                },
                if odd {
                    CellValue::Null
                } else {
                    CellValue::List(vec![CellValue::Int64(i), CellValue::Int64(-2)])
                },
            ]
        }
        // Insert six rows into a fresh store, with the indexes either declared
        // up front or added afterwards by backfill, and return everything stored.
        async fn store_contents(backfill: bool) -> BTreeMap<Key, Bytes> {
            let state = MockState {
                kv: Arc::new(Mutex::new(BTreeMap::new())),
                range_calls: Arc::new(AtomicUsize::new(0)),
                range_reduce_calls: Arc::new(AtomicUsize::new(0)),
                sequence_number: Arc::new(AtomicU64::new(0)),
            };
            let (base_url, shutdown_tx) = spawn_mock_server(state.clone()).await;
            let client = StoreClient::new(&base_url);
            let schema = |indexes| {
                KvSchema::new(client.unprefixed())
                    .table("t", columns(), vec!["id".into(), "seq".into()], indexes)
                    .unwrap()
            };
            let insert_schema = schema(if backfill { vec![] } else { indexes() });
            let mut writer = insert_schema.batch_writer();
            for i in 0..6 {
                writer.insert("t", row(i)).unwrap();
            }
            writer.flush().await.unwrap();
            if backfill {
                let report = schema(indexes())
                    .backfill_added_indexes_with_options(
                        "t",
                        &[],
                        IndexBackfillOptions {
                            row_batch_size: NonZeroUsize::new(4).unwrap(),
                            start_cursor: None,
                        },
                    )
                    .await
                    .unwrap();
                assert_eq!(report.index_entries_written, 18);
            }
            let _ = shutdown_tx.send(());
            let contents = state.kv.lock().unwrap().clone();
            contents
        }

        let inserted = store_contents(false).await;
        assert_eq!(inserted.len(), 24);
        assert_eq!(store_contents(true).await, inserted);
    }

    #[tokio::test]
    async fn backfill_added_indexes_writes_zorder_entries_for_existing_rows() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state.clone()).await;
        let client = StoreClient::new(&base_url);

        let seed_schema = KvSchema::new(client.unprefixed())
            .table(
                "points",
                vec![
                    TableColumnConfig::new("x", DataType::Int64, false),
                    TableColumnConfig::new("y", DataType::Int64, false),
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("value", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![],
            )
            .expect("seed schema");
        let mut writer = seed_schema.batch_writer();
        for (x, y, id, value) in [(1, 1, 11, 110), (1, 2, 12, 120), (2, 1, 21, 210)] {
            writer
                .insert(
                    "points",
                    vec![
                        CellValue::Int64(x),
                        CellValue::Int64(y),
                        CellValue::Int64(id),
                        CellValue::Int64(value),
                    ],
                )
                .expect("seed row");
        }
        writer.flush().await.expect("seed flush");

        let backfill_schema = KvSchema::new(client.unprefixed())
            .table(
                "points",
                vec![
                    TableColumnConfig::new("x", DataType::Int64, false),
                    TableColumnConfig::new("y", DataType::Int64, false),
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("value", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![
                    IndexSpec::z_order("xy_z", vec!["x".to_string(), "y".to_string()])
                        .expect("valid index")
                        .with_cover_columns(vec!["value".to_string()]),
                ],
            )
            .expect("backfill schema");
        let report = backfill_schema
            .backfill_added_indexes_with_options(
                "points",
                &[],
                IndexBackfillOptions {
                    row_batch_size: NonZeroUsize::new(2).unwrap(),
                    start_cursor: None,
                },
            )
            .await
            .expect("backfill should succeed");
        assert_eq!(report.scanned_rows, 3);
        assert_eq!(report.index_entries_written, 3);

        let guard = state.kv.lock().expect("kv mutex poisoned");
        let index_entry = guard
            .keys()
            .find(|key| matches_secondary_index_key(0, 1, key))
            .cloned()
            .expect("z-order backfill should create index entry");
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("x", DataType::Int64, false),
                TableColumnConfig::new("y", DataType::Int64, false),
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("value", DataType::Int64, false),
            ],
            vec!["id".to_string()],
            vec![
                IndexSpec::z_order("xy_z", vec!["x".to_string(), "y".to_string()]).expect("valid"),
            ],
        )
        .expect("config");
        let model = TableModel::from_config(&config).expect("model");
        let spec = model
            .resolve_index_specs(&config.index_specs)
            .expect("specs")
            .remove(0);
        let decoded = decode_secondary_index_key(model.table_prefix, &spec, &model, &index_entry)
            .expect("decode z-order key");
        let x_idx = *model.columns_by_name.get("x").unwrap();
        let y_idx = *model.columns_by_name.get("y").unwrap();
        assert!(matches!(
            decoded.values.get(&x_idx),
            Some(CellValue::Int64(_))
        ));
        assert!(matches!(
            decoded.values.get(&y_idx),
            Some(CellValue::Int64(_))
        ));

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn backfill_added_indexes_requires_append_only_index_evolution() {
        let client = StoreClient::new("http://127.0.0.1:1");
        let schema = KvSchema::new(client.unprefixed())
            .table(
                "orders",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("status", DataType::Utf8, false),
                    TableColumnConfig::new("amount_cents", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![
                    IndexSpec::new("status_idx", vec!["status".to_string()]).expect("valid"),
                    IndexSpec::new("amount_idx", vec!["amount_cents".to_string()]).expect("valid"),
                ],
            )
            .expect("schema");

        let previous_specs =
            vec![IndexSpec::new("amount_idx", vec!["amount_cents".to_string()]).expect("valid")];
        let err = schema
            .backfill_added_indexes("orders", &previous_specs)
            .await
            .expect_err("non-append-only evolution should be rejected");
        assert!(
            matches!(
                &err,
                DataFusionError::Plan(msg)
                    if msg.contains("index evolution must be append-only")
            ),
            "{err}"
        );
    }

    /// Backfill rejects changes to an existing index's cover columns or layout.
    #[tokio::test]
    async fn backfill_added_indexes_rejects_cover_or_layout_changes() {
        // Both cases use the same current indexes to isolate changes in the previous specs.
        let table = |previous: Vec<IndexSpec>| {
            // The current schema gives status_idx a cover column and amount_idx a ZOrder layout.
            let client = StoreClient::new("http://127.0.0.1:1");
            let schema = KvSchema::new(client.unprefixed())
                .table(
                    "orders",
                    vec![
                        TableColumnConfig::new("id", DataType::Int64, false),
                        TableColumnConfig::new("status", DataType::Utf8, false),
                        TableColumnConfig::new("amount_cents", DataType::Int64, false),
                    ],
                    vec!["id".to_string()],
                    vec![
                        IndexSpec::new("status_idx", vec!["status".to_string()])
                            .expect("index spec must be valid")
                            .with_cover_columns(vec!["amount_cents".to_string()]),
                        IndexSpec::new("amount_idx", vec!["amount_cents".to_string()])
                            .expect("index spec must be valid")
                            .with_layout(IndexLayout::ZOrder),
                    ],
                )
                .expect("schema must build");

            // Existing index definitions must match before backfill reads stored rows.
            async move { schema.backfill_added_indexes("orders", &previous).await }
        };

        // Each case changes only cover columns or layout while keeping names and key columns fixed.
        for previous in [
            vec![
                IndexSpec::new("status_idx", vec!["status".to_string()])
                    .expect("index spec must be valid"),
                IndexSpec::new("amount_idx", vec!["amount_cents".to_string()])
                    .expect("index spec must be valid")
                    .with_layout(IndexLayout::ZOrder),
            ],
            vec![
                IndexSpec::new("status_idx", vec!["status".to_string()])
                    .expect("index spec must be valid")
                    .with_cover_columns(vec!["amount_cents".to_string()]),
                IndexSpec::new("amount_idx", vec!["amount_cents".to_string()])
                    .expect("index spec must be valid"),
            ],
        ] {
            // Backfill must reject both changes as modifications to an existing index.
            let err = table(previous)
                .await
                .expect_err("changed cover columns or layout must be rejected");
            assert!(
                matches!(
                    &err,
                    DataFusionError::Plan(msg)
                        if msg.contains("index evolution must be append-only")
                ),
                "{err}"
            );
        }
    }

    #[tokio::test]
    async fn backfill_added_indexes_is_noop_when_no_new_indexes() {
        // `existing` is both the table's only index and the backfill's previous index, so
        // nothing needs backfilling.
        let client = StoreClient::new("http://127.0.0.1:1");
        let existing = IndexSpec::new("status_idx", vec!["status".to_string()])
            .expect("valid")
            .with_cover_columns(vec!["amount_cents".to_string()]);
        let schema = KvSchema::new(client.unprefixed())
            .table(
                "orders",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("status", DataType::Utf8, false),
                    TableColumnConfig::new("amount_cents", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![existing.clone()],
            )
            .expect("schema");

        // A no-op backfill still reports `Started` with zero indexes and then `Completed`, so
        // progress consumers see the run start and finish.
        let (progress_tx, mut progress_rx) = mpsc::unbounded_channel();
        let report = schema
            .backfill_added_indexes_with_options_and_progress(
                "orders",
                &[existing],
                IndexBackfillOptions::default(),
                &progress_tx,
            )
            .await
            .expect("no-op backfill should succeed");
        assert_eq!(report, IndexBackfillReport::default());
        assert!(matches!(
            progress_rx.try_recv().unwrap(),
            IndexBackfillEvent::Started { table_name, indexes_backfilled: 0, .. }
                if table_name == "orders"
        ));
        assert_eq!(
            progress_rx.try_recv().unwrap(),
            IndexBackfillEvent::Completed { report }
        );
        assert!(matches!(
            progress_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }

    #[tokio::test]
    async fn backfill_added_indexes_emits_progress_events() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state.clone()).await;
        let client = StoreClient::new(&base_url);

        let seed_schema = KvSchema::new(client.unprefixed())
            .table(
                "orders",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("status", DataType::Utf8, false),
                    TableColumnConfig::new("amount_cents", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![],
            )
            .expect("seed schema");
        let mut writer = seed_schema.batch_writer();
        for i in 0..5i64 {
            writer
                .insert(
                    "orders",
                    vec![
                        CellValue::Int64(i),
                        CellValue::Utf8("open".to_string()),
                        CellValue::Int64(i * 10),
                    ],
                )
                .expect("seed row");
        }
        writer.flush().await.expect("seed flush");

        let backfill_schema = KvSchema::new(client.unprefixed())
            .table(
                "orders",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("status", DataType::Utf8, false),
                    TableColumnConfig::new("amount_cents", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![IndexSpec::new("status_idx", vec!["status".to_string()]).expect("valid")],
            )
            .expect("backfill schema");

        let (progress_tx, mut progress_rx) = mpsc::unbounded_channel();
        let report = backfill_schema
            .backfill_added_indexes_with_options_and_progress(
                "orders",
                &[],
                IndexBackfillOptions {
                    row_batch_size: NonZeroUsize::new(2).unwrap(),
                    start_cursor: None,
                },
                &progress_tx,
            )
            .await
            .expect("backfill should succeed");
        assert_eq!(state.range_calls.load(AtomicOrdering::SeqCst), 1);
        drop(progress_tx);

        let mut saw_started = false;
        let mut saw_completed = false;
        let mut progress_events = 0usize;
        while let Some(event) = progress_rx.recv().await {
            match event {
                IndexBackfillEvent::Started {
                    table_name,
                    indexes_backfilled,
                    row_batch_size,
                    ..
                } => {
                    saw_started = true;
                    assert_eq!(table_name, "orders");
                    assert_eq!(indexes_backfilled, 1);
                    assert_eq!(row_batch_size.get(), 2);
                }
                IndexBackfillEvent::Progress {
                    scanned_rows,
                    index_entries_written,
                    ..
                } => {
                    progress_events += 1;
                    assert!(scanned_rows >= 1);
                    assert_eq!(scanned_rows, index_entries_written);
                }
                IndexBackfillEvent::Completed {
                    report: completed_report,
                } => {
                    saw_completed = true;
                    assert_eq!(completed_report, report);
                }
            }
        }
        assert!(saw_started);
        assert!(saw_completed);
        assert!(progress_events >= 1);

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn backfill_resume_cursor_respects_namespace_capacity() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state.clone()).await;
        let prefix = exoware_sdk::StoreKeyPrefix::new(vec![42; 245]).unwrap();
        let store = StoreClient::new(&base_url).prefixed(prefix.clone());
        let columns = vec![
            TableColumnConfig::new("id", DataType::Int64, false),
            TableColumnConfig::new("tag", DataType::FixedSizeBinary(0), false),
        ];
        let seed = KvSchema::new(store.clone())
            .table("rows", columns.clone(), vec!["id".into()], vec![])
            .unwrap();
        let mut writer = seed.batch_writer();
        for id in [0, 1, i64::MAX] {
            writer
                .insert(
                    "rows",
                    vec![CellValue::Int64(id), CellValue::FixedSizeBinary(vec![])],
                )
                .unwrap();
        }
        writer.flush().await.unwrap();
        let schema = KvSchema::new(store)
            .table(
                "rows",
                columns,
                vec!["id".into()],
                vec![IndexSpec::new("tag_idx", vec!["tag".into()]).unwrap()],
            )
            .unwrap();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let report = schema
            .backfill_added_indexes_with_options_and_progress(
                "rows",
                &[],
                IndexBackfillOptions {
                    row_batch_size: NonZeroUsize::new(1).unwrap(),
                    start_cursor: None,
                },
                &tx,
            )
            .await
            .unwrap();
        assert_eq!(report.scanned_rows, 3);
        drop(tx);
        let mut cursors = Vec::new();
        while let Some(event) = rx.recv().await {
            if let IndexBackfillEvent::Progress { next_cursor, .. } = event {
                cursors.push(next_cursor);
            }
        }
        assert_eq!(cursors.len(), 3);
        let cursor = cursors[0].clone().expect("another primary key fits");
        prefix
            .encode_key(&cursor)
            .expect("persisted cursor must fit");
        assert_eq!(
            cursors[2], None,
            "last primary key has no successor in its family"
        );
        let resumed = schema
            .backfill_added_indexes_with_options(
                "rows",
                &[],
                IndexBackfillOptions {
                    row_batch_size: NonZeroUsize::new(1).unwrap(),
                    start_cursor: Some(cursor),
                },
            )
            .await
            .unwrap();
        assert_eq!(resumed.scanned_rows, 2);
        {
            let rows = state.kv.lock().unwrap();
            assert_eq!(rows.len(), 6);
            assert!(rows.keys().all(|key| key.len() == 254));
        }
        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn backfill_added_indexes_can_resume_from_start_cursor() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state.clone()).await;
        let client = StoreClient::new(&base_url);

        let seed_schema = KvSchema::new(client.unprefixed())
            .table(
                "orders",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("status", DataType::Utf8, false),
                    TableColumnConfig::new("amount_cents", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![],
            )
            .expect("seed schema");
        let mut writer = seed_schema.batch_writer();
        for i in 0..6i64 {
            writer
                .insert(
                    "orders",
                    vec![
                        CellValue::Int64(i),
                        CellValue::Utf8("open".to_string()),
                        CellValue::Int64(i * 10),
                    ],
                )
                .expect("seed row");
        }
        writer.flush().await.expect("seed flush");

        let backfill_schema = KvSchema::new(client.unprefixed())
            .table(
                "orders",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("status", DataType::Utf8, false),
                    TableColumnConfig::new("amount_cents", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![IndexSpec::new("status_idx", vec!["status".to_string()]).expect("valid")],
            )
            .expect("backfill schema");

        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::Int64, false),
                TableColumnConfig::new("status", DataType::Utf8, false),
                TableColumnConfig::new("amount_cents", DataType::Int64, false),
            ],
            vec!["id".to_string()],
            vec![],
        )
        .expect("valid config");
        let model = TableModel::from_config(&config).expect("model");
        let resume_value = CellValue::Int64(3);
        let resume_key =
            encode_primary_key(model.table_prefix, &[&resume_value], &model).expect("resume key");

        let report = backfill_schema
            .backfill_added_indexes_with_options(
                "orders",
                &[],
                IndexBackfillOptions {
                    row_batch_size: NonZeroUsize::new(2).unwrap(),
                    start_cursor: Some(resume_key.clone()),
                },
            )
            .await
            .expect("resume backfill should succeed");
        assert_eq!(report.scanned_rows, 3);
        assert_eq!(report.index_entries_written, 3);

        {
            let guard = state.kv.lock().expect("kv mutex poisoned");
            let index_rows = guard
                .keys()
                .filter(|key| matches_secondary_index_key(0, 1, key))
                .count();
            assert_eq!(index_rows, 3);
        }

        let resume_payload = model
            .primary_key_prefix
            .strip(&resume_key)
            .expect("resume payload");
        let wrong_prefix = secondary_index_prefix(model.table_prefix, NonZeroU8::MIN)
            .expect("secondary prefix")
            .encode(&resume_payload)
            .expect("wrong prefix key");
        let err = backfill_schema
            .backfill_added_indexes_with_options(
                "orders",
                &[],
                IndexBackfillOptions {
                    row_batch_size: NonZeroUsize::new(2).unwrap(),
                    start_cursor: Some(wrong_prefix),
                },
            )
            .await
            .expect_err("wrong key prefix must be rejected");
        assert!(
            matches!(&err, DataFusionError::Plan(msg) if msg.contains("primary-key prefix")),
            "{err}"
        );

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn covering_index_scan_fails_closed_when_covering_payload_missing() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state.clone()).await;
        let client = StoreClient::new(&base_url);

        let schema = KvSchema::new(client.unprefixed())
            .table(
                "orders",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("status", DataType::Utf8, false),
                    TableColumnConfig::new("amount_cents", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![IndexSpec::new("status_idx", vec!["status".to_string()])
                    .expect("valid")
                    .with_cover_columns(vec!["amount_cents".to_string()])],
            )
            .expect("schema");
        let mut writer = schema.batch_writer();
        for id in 0..4i64 {
            writer
                .insert(
                    "orders",
                    vec![
                        CellValue::Int64(id),
                        CellValue::Utf8("open".to_string()),
                        CellValue::Int64(id * 10),
                    ],
                )
                .expect("row");
        }
        writer.flush().await.expect("flush");

        {
            let mut guard = state.kv.lock().expect("kv mutex poisoned");
            let key = guard
                .keys()
                .find(|key| matches_secondary_index_key(0, 1, key))
                .expect("index row should exist")
                .clone();
            guard.insert(key, Bytes::new());
        }

        let ctx = SqlContext::new(schema.store().clone());
        ctx.register_schema(schema).expect("register");
        let df = ctx
            .sql("SELECT amount_cents FROM orders WHERE status = 'open'")
            .await
            .expect("query should plan");
        let err = df
            .collect()
            .await
            .expect_err("missing covering payload must fail closed");
        assert!(err
            .to_string()
            .contains("secondary index entry missing covering payload"));

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn covering_index_scan_fails_closed_when_covering_payload_is_corrupt() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state.clone()).await;
        let client = StoreClient::new(&base_url);

        let schema = KvSchema::new(client.unprefixed())
            .table(
                "orders",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("status", DataType::Utf8, false),
                    TableColumnConfig::new("amount_cents", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![IndexSpec::new("status_idx", vec!["status".to_string()])
                    .expect("valid")
                    .with_cover_columns(vec!["amount_cents".to_string()])],
            )
            .expect("schema");
        let mut writer = schema.batch_writer();
        for id in 0..4i64 {
            writer
                .insert(
                    "orders",
                    vec![
                        CellValue::Int64(id),
                        CellValue::Utf8("open".to_string()),
                        CellValue::Int64(id * 10),
                    ],
                )
                .expect("row");
        }
        writer.flush().await.expect("flush");

        {
            let mut guard = state.kv.lock().expect("kv mutex poisoned");
            let key = guard
                .keys()
                .find(|key| matches_secondary_index_key(0, 1, key))
                .expect("index row should exist")
                .clone();
            guard.insert(key, Bytes::from_static(b"not-codec"));
        }

        let ctx = SqlContext::new(schema.store().clone());
        ctx.register_schema(schema).expect("register");
        let df = ctx
            .sql("SELECT amount_cents FROM orders WHERE status = 'open'")
            .await
            .expect("query should plan");
        let err = df
            .collect()
            .await
            .expect_err("corrupt covering payload must fail closed");
        assert!(err.to_string().contains("invalid covering index payload"));

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn non_covering_index_uses_point_lookup_instead_of_full_scan() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state.clone()).await;
        let client = StoreClient::new(&base_url);

        let schema = KvSchema::new(client.unprefixed())
            .table(
                "orders",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("status", DataType::Utf8, false),
                    TableColumnConfig::new("amount_cents", DataType::Int64, false),
                    TableColumnConfig::new("notes", DataType::Utf8, true),
                ],
                vec!["id".to_string()],
                vec![IndexSpec::new("status_idx", vec!["status".to_string()]).expect("valid")],
            )
            .expect("schema");
        let mut writer = schema.batch_writer();
        writer
            .insert(
                "orders",
                vec![
                    CellValue::Int64(1),
                    CellValue::Utf8("open".to_string()),
                    CellValue::Int64(100),
                    CellValue::Utf8("first".to_string()),
                ],
            )
            .expect("row");
        writer
            .insert(
                "orders",
                vec![
                    CellValue::Int64(2),
                    CellValue::Utf8("closed".to_string()),
                    CellValue::Int64(200),
                    CellValue::Utf8("second".to_string()),
                ],
            )
            .expect("row");
        writer
            .insert(
                "orders",
                vec![
                    CellValue::Int64(3),
                    CellValue::Utf8("open".to_string()),
                    CellValue::Int64(300),
                    CellValue::Utf8("third".to_string()),
                ],
            )
            .expect("row");
        writer.flush().await.expect("flush");

        let ctx = SqlContext::new(schema.store().clone());
        ctx.register_schema(schema).expect("register");

        let df = ctx
            .sql("SELECT id, notes FROM orders WHERE status = 'open' ORDER BY id")
            .await
            .expect("plan");
        let batches = df.collect().await.expect("non-covering index lookup");
        let ids: Vec<i64> = batches
            .iter()
            .flat_map(|b| {
                b.column(0)
                    .as_any()
                    .downcast_ref::<datafusion::arrow::array::Int64Array>()
                    .unwrap()
                    .iter()
                    .map(|v| v.unwrap())
            })
            .collect();
        let notes: Vec<String> = batches
            .iter()
            .flat_map(|b| {
                b.column(1)
                    .as_any()
                    .downcast_ref::<datafusion::arrow::array::StringArray>()
                    .unwrap()
                    .iter()
                    .map(|v| v.unwrap().to_string())
            })
            .collect();
        assert_eq!(ids, vec![1, 3]);
        assert_eq!(notes, vec!["first", "third"]);

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn backfill_resume_cursor_can_continue_without_skips_or_duplicates() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state.clone()).await;
        let client = StoreClient::new(&base_url);

        let seed_schema = KvSchema::new(client.unprefixed())
            .table(
                "orders",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("status", DataType::Utf8, false),
                    TableColumnConfig::new("amount_cents", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![],
            )
            .expect("seed schema");
        let mut writer = seed_schema.batch_writer();
        for i in 0..8i64 {
            writer
                .insert(
                    "orders",
                    vec![
                        CellValue::Int64(i),
                        CellValue::Utf8("open".to_string()),
                        CellValue::Int64(i * 10),
                    ],
                )
                .expect("seed row");
        }
        writer.flush().await.expect("seed flush");

        let backfill_schema = KvSchema::new(client.unprefixed())
            .table(
                "orders",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("status", DataType::Utf8, false),
                    TableColumnConfig::new("amount_cents", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![IndexSpec::new("status_idx", vec!["status".to_string()]).expect("valid")],
            )
            .expect("backfill schema");

        let task_schema = KvSchema::new(client.unprefixed())
            .table(
                "orders",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("status", DataType::Utf8, false),
                    TableColumnConfig::new("amount_cents", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![IndexSpec::new("status_idx", vec!["status".to_string()]).expect("valid")],
            )
            .expect("task schema");
        let (progress_tx, mut progress_rx) = mpsc::unbounded_channel();
        let handle = tokio::spawn(async move {
            task_schema
                .backfill_added_indexes_with_options_and_progress(
                    "orders",
                    &[],
                    IndexBackfillOptions {
                        row_batch_size: NonZeroUsize::new(2).unwrap(),
                        start_cursor: None,
                    },
                    &progress_tx,
                )
                .await
        });

        let mut resume_cursor = None;
        while let Some(event) = progress_rx.recv().await {
            if let IndexBackfillEvent::Progress { next_cursor, .. } = event {
                resume_cursor = next_cursor;
                break;
            }
        }
        handle.abort();
        let resume_cursor =
            resume_cursor.expect("first progress event should provide resume cursor");

        let report = backfill_schema
            .backfill_added_indexes_with_options(
                "orders",
                &[],
                IndexBackfillOptions {
                    row_batch_size: NonZeroUsize::new(2).unwrap(),
                    start_cursor: Some(resume_cursor),
                },
            )
            .await
            .expect("resume backfill should succeed");
        assert_eq!(report.scanned_rows, 6);

        let guard = state.kv.lock().expect("kv mutex poisoned");
        let base_rows = guard
            .keys()
            .filter(|key| matches_primary_key(0, key))
            .count();
        let index_rows = guard
            .keys()
            .filter(|key| matches_secondary_index_key(0, 1, key))
            .count();
        assert_eq!(base_rows, 8);
        assert_eq!(
            index_rows, 8,
            "resume should backfill each row exactly once"
        );

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn concurrent_writes_during_backfill_preserve_index_correctness() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state.clone()).await;
        let client = StoreClient::new(&base_url);

        let seed_schema = KvSchema::new(client.unprefixed())
            .table(
                "orders",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("status", DataType::Utf8, false),
                    TableColumnConfig::new("amount_cents", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![],
            )
            .expect("seed schema");
        let mut seed_writer = seed_schema.batch_writer();
        for i in 0..40i64 {
            seed_writer
                .insert(
                    "orders",
                    vec![
                        CellValue::Int64(i),
                        CellValue::Utf8(if i % 2 == 0 { "open" } else { "closed" }.to_string()),
                        CellValue::Int64(i * 10),
                    ],
                )
                .expect("seed row");
        }
        seed_writer.flush().await.expect("seed flush");

        let backfill_schema = KvSchema::new(client.unprefixed())
            .table(
                "orders",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("status", DataType::Utf8, false),
                    TableColumnConfig::new("amount_cents", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![IndexSpec::new("status_idx", vec!["status".to_string()])
                    .expect("valid")
                    .with_cover_columns(vec!["amount_cents".to_string()])],
            )
            .expect("backfill schema");

        let task_schema = KvSchema::new(client.unprefixed())
            .table(
                "orders",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("status", DataType::Utf8, false),
                    TableColumnConfig::new("amount_cents", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![IndexSpec::new("status_idx", vec!["status".to_string()])
                    .expect("valid")
                    .with_cover_columns(vec!["amount_cents".to_string()])],
            )
            .expect("task schema");
        let (progress_tx, mut progress_rx) = mpsc::unbounded_channel();
        let handle = tokio::spawn(async move {
            task_schema
                .backfill_added_indexes_with_options_and_progress(
                    "orders",
                    &[],
                    IndexBackfillOptions {
                        row_batch_size: NonZeroUsize::new(5).unwrap(),
                        start_cursor: None,
                    },
                    &progress_tx,
                )
                .await
        });

        while let Some(event) = progress_rx.recv().await {
            if matches!(event, IndexBackfillEvent::Progress { .. }) {
                break;
            }
        }

        let mut concurrent_writer = backfill_schema.batch_writer();
        for id in [100i64, 101i64] {
            concurrent_writer
                .insert(
                    "orders",
                    vec![
                        CellValue::Int64(id),
                        CellValue::Utf8("open".to_string()),
                        CellValue::Int64(id * 10),
                    ],
                )
                .expect("concurrent row");
        }
        concurrent_writer.flush().await.expect("concurrent flush");

        let report = handle
            .await
            .expect("backfill task join")
            .expect("backfill result");
        assert!(
            report.scanned_rows >= 40,
            "backfill should at least scan the original historical rows"
        );

        let guard = state.kv.lock().expect("kv mutex poisoned");
        let base_rows = guard
            .keys()
            .filter(|key| matches_primary_key(0, key))
            .count();
        let index_rows = guard
            .keys()
            .filter(|key| matches_secondary_index_key(0, 1, key))
            .count();
        assert_eq!(base_rows, 42);
        assert_eq!(
            index_rows, 42,
            "historical backfill plus concurrent indexed writes should leave one index row per base row"
        );

        let _ = shutdown_tx.send(());
    }

    #[derive(Clone)]
    struct DeferredChunkRangeHarness {
        first_chunk_sent: Arc<Notify>,
        release_second_chunk: Arc<Notify>,
        first_frame: ProtoRangeFrame,
        second_frame: ProtoRangeFrame,
    }

    impl QueryService for DeferredChunkRangeHarness {
        async fn get(
            &self,
            _ctx: Context,
            _request: ServiceRequest<'_, ProtoGetRequest>,
        ) -> connectrpc::ServiceResult<ProtoGetResponse> {
            Err(ConnectError::unimplemented("test harness"))
        }

        async fn get_many(
            &self,
            _ctx: Context,
            _request: ServiceRequest<'_, ProtoGetManyRequest>,
        ) -> connectrpc::ServiceResult<connectrpc::ServiceStream<ProtoGetManyFrame>> {
            Err(ConnectError::unimplemented("test harness"))
        }

        async fn range(
            &self,
            _ctx: Context,
            _request: ServiceRequest<'_, ProtoRangeRequest>,
        ) -> connectrpc::ServiceResult<connectrpc::ServiceStream<ProtoRangeFrame>> {
            let first_chunk_sent = self.first_chunk_sent.clone();
            let release_second_chunk = self.release_second_chunk.clone();
            let first_frame = self.first_frame.clone();
            let second_frame = self.second_frame.clone();
            let stream = stream::try_unfold(0u8, move |state| {
                let first_chunk_sent = first_chunk_sent.clone();
                let release_second_chunk = release_second_chunk.clone();
                let first_frame = first_frame.clone();
                let second_frame = second_frame.clone();
                async move {
                    match state {
                        0 => {
                            first_chunk_sent.notify_one();
                            Ok(Some((first_frame, 1)))
                        }
                        1 => {
                            release_second_chunk.notified().await;
                            Ok(Some((second_frame, 2)))
                        }
                        _ => Ok(None),
                    }
                }
            });
            Ok(connectrpc::Response::stream(stream))
        }

        async fn reduce(
            &self,
            _ctx: Context,
            _request: ServiceRequest<'_, ProtoReduceRequest>,
        ) -> connectrpc::ServiceResult<connectrpc::ServiceStream<ProtoReduceResponse>> {
            Err(ConnectError::unimplemented("test harness"))
        }

        async fn range_many(
            &self,
            _ctx: Context,
            _request: ServiceRequest<'_, ProtoRangeManyRequest>,
        ) -> connectrpc::ServiceResult<connectrpc::ServiceStream<ProtoRangeManyFrame>> {
            Err(ConnectError::unimplemented("test harness"))
        }

        async fn reduce_many(
            &self,
            _ctx: Context,
            _request: ServiceRequest<'_, ProtoReduceManyRequest>,
        ) -> connectrpc::ServiceResult<connectrpc::ServiceStream<ProtoReduceManyFrame>> {
            Err(ConnectError::unimplemented("test harness"))
        }
    }

    #[derive(Clone)]
    struct ObservedLimitRangeHarness {
        request_received: Arc<Notify>,
        release_second_chunk: Arc<Notify>,
        observed_limit: Arc<AtomicUsize>,
        observed_mode: Arc<AtomicUsize>,
        first_frame: ProtoRangeFrame,
        second_frame: ProtoRangeFrame,
    }

    impl QueryService for ObservedLimitRangeHarness {
        async fn get(
            &self,
            _ctx: Context,
            _request: ServiceRequest<'_, ProtoGetRequest>,
        ) -> connectrpc::ServiceResult<ProtoGetResponse> {
            Err(ConnectError::unimplemented("test harness"))
        }

        async fn get_many(
            &self,
            _ctx: Context,
            _request: ServiceRequest<'_, ProtoGetManyRequest>,
        ) -> connectrpc::ServiceResult<connectrpc::ServiceStream<ProtoGetManyFrame>> {
            Err(ConnectError::unimplemented("test harness"))
        }

        async fn range(
            &self,
            _ctx: Context,
            request: ServiceRequest<'_, ProtoRangeRequest>,
        ) -> connectrpc::ServiceResult<connectrpc::ServiceStream<ProtoRangeFrame>> {
            let limit = request.limit.map(|v| v as usize).unwrap_or(usize::MAX);
            self.observed_limit.store(limit, AtomicOrdering::SeqCst);
            let mode = match parse_range_mode(request.mode) {
                Ok(RangeMode::Forward) => 0,
                Ok(RangeMode::Reverse) => 1,
                Err(_) => usize::MAX,
            };
            self.observed_mode.store(mode, AtomicOrdering::SeqCst);
            self.request_received.notify_one();
            let release_second_chunk = self.release_second_chunk.clone();
            let first_frame = self.first_frame.clone();
            let second_frame = self.second_frame.clone();

            // Keep the response open after the first frame even when it satisfies the limit
            let stream = stream::try_unfold(0u8, move |state| {
                let release_second_chunk = release_second_chunk.clone();
                let first_frame = first_frame.clone();
                let second_frame = second_frame.clone();
                async move {
                    match state {
                        0 => Ok(Some((first_frame, 1))),
                        1 => {
                            release_second_chunk.notified().await;
                            if limit > 1 {
                                Ok(Some((second_frame, 2)))
                            } else {
                                Ok(None)
                            }
                        }
                        _ => Ok(None),
                    }
                }
            });
            Ok(connectrpc::Response::stream(stream))
        }

        async fn reduce(
            &self,
            _ctx: Context,
            _request: ServiceRequest<'_, ProtoReduceRequest>,
        ) -> connectrpc::ServiceResult<connectrpc::ServiceStream<ProtoReduceResponse>> {
            Err(ConnectError::unimplemented("test harness"))
        }

        async fn range_many(
            &self,
            _ctx: Context,
            _request: ServiceRequest<'_, ProtoRangeManyRequest>,
        ) -> connectrpc::ServiceResult<connectrpc::ServiceStream<ProtoRangeManyFrame>> {
            Err(ConnectError::unimplemented("test harness"))
        }

        async fn reduce_many(
            &self,
            _ctx: Context,
            _request: ServiceRequest<'_, ProtoReduceManyRequest>,
        ) -> connectrpc::ServiceResult<connectrpc::ServiceStream<ProtoReduceManyFrame>> {
            Err(ConnectError::unimplemented("test harness"))
        }
    }

    #[tokio::test]
    async fn kv_scan_streaming_range_reads_emit_first_batch_before_full_range_completes() {
        let model = Arc::new(simple_int64_model(0));
        let first_chunk_sent = Arc::new(Notify::new());
        let release_second_chunk = Arc::new(Notify::new());

        let encoded_row = (StoredRow { values: vec![None] }).encode().to_vec();

        let first_results = {
            let mut results = Vec::with_capacity(BATCH_FLUSH_ROWS);
            for id in 0..BATCH_FLUSH_ROWS {
                let key =
                    encode_primary_key(model.table_prefix, &[&CellValue::Int64(id as i64)], &model)
                        .expect("primary key");
                results.push((key, encoded_row.clone()));
            }
            results
        };
        let first_frame = proto_range_entries_frame(first_results);

        let second_results = {
            let key = encode_primary_key(
                model.table_prefix,
                &[&CellValue::Int64(BATCH_FLUSH_ROWS as i64)],
                &model,
            )
            .expect("primary key");
            vec![(key, encoded_row)]
        };
        let second_frame = proto_range_entries_frame(second_results);

        let harness = DeferredChunkRangeHarness {
            first_chunk_sent: first_chunk_sent.clone(),
            release_second_chunk: release_second_chunk.clone(),
            first_frame,
            second_frame,
        };
        let connect = ConnectRpcService::new(QueryServiceServer::new(harness))
            .with_compression(connect_compression_registry());
        let app = Router::new().fallback_service(connect);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test listener")
            .tap_io(set_tcp_nodelay);
        let url = format!("http://{}", listener.local_addr().expect("listener addr"));
        tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve test app");
        });

        let client = StoreClient::new(&url);
        let scan = unfiltered_scan(client, model.clone(), None);

        let missing_session = DataFusionSessionContext::new();
        assert!(matches!(
            scan.execute(0, missing_session.task_ctx()),
            Err(datafusion::common::DataFusionError::Configuration(_))
        ));
        let session_ctx = SqlContext::new(scan.store.clone());
        let mut stream = scan
            .execute(0, session_ctx.datafusion().task_ctx())
            .expect("scan execute should start");

        tokio::time::timeout(Duration::from_secs(1), first_chunk_sent.notified())
            .await
            .expect("server should send first range frame");
        let first_batch = tokio::time::timeout(Duration::from_millis(200), stream.try_next())
            .await
            .expect("first record batch should arrive before the second stream chunk is released")
            .expect("stream poll should succeed")
            .expect("expected first record batch");
        assert_eq!(first_batch.num_rows(), BATCH_FLUSH_ROWS);

        release_second_chunk.notify_one();

        let second_batch = stream
            .try_next()
            .await
            .expect("second poll should succeed")
            .expect("expected second record batch");
        assert_eq!(second_batch.num_rows(), 1);
        assert!(
            stream
                .try_next()
                .await
                .expect("stream completion poll")
                .is_none(),
            "stream should finish after the second batch"
        );
    }

    #[tokio::test]
    async fn kv_scan_sql_limit_is_pushed_upstream_on_exact_streaming_scan() {
        let request_received = Arc::new(Notify::new());
        let release_second_chunk = Arc::new(Notify::new());
        let observed_limit = Arc::new(AtomicUsize::new(0));
        let observed_mode = Arc::new(AtomicUsize::new(usize::MAX));
        let model = simple_int64_model(0);

        let encoded_row = (StoredRow { values: vec![None] }).encode().to_vec();

        let first_key = encode_primary_key(model.table_prefix, &[&CellValue::Int64(1)], &model)
            .expect("first primary key");
        let second_key = encode_primary_key(model.table_prefix, &[&CellValue::Int64(2)], &model)
            .expect("second primary key");

        let first_frame = proto_range_entries_frame(vec![(first_key, encoded_row.clone())]);
        let second_frame = proto_range_entries_frame(vec![(second_key, encoded_row)]);

        let harness = ObservedLimitRangeHarness {
            request_received: request_received.clone(),
            release_second_chunk: release_second_chunk.clone(),
            observed_limit: observed_limit.clone(),
            observed_mode,
            first_frame,
            second_frame,
        };
        let connect = ConnectRpcService::new(QueryServiceServer::new(harness))
            .with_compression(connect_compression_registry());
        let app = Router::new().fallback_service(connect);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test listener")
            .tap_io(set_tcp_nodelay);
        let url = format!("http://{}", listener.local_addr().expect("listener addr"));
        tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve test app");
        });

        let client = StoreClient::new(&url);
        let schema = KvSchema::new(client.unprefixed())
            .table(
                "items",
                vec![TableColumnConfig::new("id", DataType::Int64, false)],
                vec!["id".to_string()],
                vec![],
            )
            .expect("schema");
        let ctx = SqlContext::new(schema.store().clone());
        ctx.register_schema(schema).expect("register");
        let (batches, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                async {
                    ctx.sql("SELECT id FROM items LIMIT 1")
                        .await
                        .expect("query")
                        .collect()
                        .await
                        .expect("collect")
                },
                async {
                    request_received.notified().await;
                    assert_eq!(
                        observed_limit.load(AtomicOrdering::SeqCst),
                        1,
                        "exact streaming scan should push SQL LIMIT upstream"
                    );
                }
            )
        })
        .await
        .expect("query with LIMIT 1 should finish without waiting for a delayed second chunk");

        assert_eq!(
            batches.iter().map(|batch| batch.num_rows()).sum::<usize>(),
            1
        );
        release_second_chunk.notify_one();
    }

    #[test]
    fn kv_scan_physical_limit_pushdown_sets_leaf_fetch() {
        let model = Arc::new(simple_int64_model(0));
        let scan = Arc::new(unfiltered_scan(
            StoreClient::new("http://127.0.0.1:0"),
            model,
            None,
        ));
        let limited: Arc<dyn ExecutionPlan> = Arc::new(GlobalLimitExec::new(scan, 0, Some(1)));

        let optimized = LimitPushdown::new()
            .optimize(limited, &ConfigOptions::new())
            .expect("limit pushdown");

        let scan = optimized
            .downcast_ref::<KvScanExec>()
            .expect("physical limit should be converted to a scan fetch");
        assert_eq!(scan.fetch(), Some(1));
    }

    #[test]
    fn kv_scan_sort_pushdown_preserves_limit() {
        let model = Arc::new(simple_int64_model(0));
        let scan = Arc::new(unfiltered_scan(
            StoreClient::new("http://127.0.0.1:0"),
            model,
            None,
        ));
        let ordering = LexOrdering::new([PhysicalSortExpr {
            expr: Arc::new(Column::new("id", 0)),
            options: SortOptions {
                descending: true,
                nulls_first: false,
            },
        }])
        .expect("ordering");
        let sorted = Arc::new(SortExec::new(ordering, scan).with_fetch(Some(1)));

        let optimized = PushdownSort::new()
            .optimize(sorted, &ConfigOptions::new())
            .expect("sort pushdown");
        let scan = optimized
            .downcast_ref::<KvScanExec>()
            .expect("sort pushdown should eliminate the sort");
        assert_eq!(scan.fetch(), Some(1));
        assert_eq!(scan.scan_direction(), RangeMode::Reverse);
    }

    #[test]
    fn kv_scan_sort_pushdown_respects_ordering_strength() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("account", DataType::Int64, false),
                TableColumnConfig::new("height", DataType::Int64, false),
            ],
            vec!["account".to_string(), "height".to_string()],
            vec![],
        )
        .expect("config");
        let model = Arc::new(TableModel::from_config(&config).expect("model"));
        let scan = unfiltered_scan(StoreClient::new("http://127.0.0.1:0"), model, Some(2));
        let ordering = LexOrdering::new([
            PhysicalSortExpr {
                expr: Arc::new(Column::new("account", 0)),
                options: SortOptions::default(),
            },
            PhysicalSortExpr {
                expr: Arc::new(Column::new("height", 1)),
                options: SortOptions::default(),
            },
        ])
        .expect("ordering");

        let SortOrderPushdownResult::Exact { inner } = scan
            .try_pushdown_sort(&ordering)
            .expect("initial sort pushdown")
        else {
            panic!("primary-key ordering should be exact");
        };
        let ordered_scan = inner.downcast_ref::<KvScanExec>().expect("ordered scan");
        let prefix = [ordering.first().clone()];
        let SortOrderPushdownResult::Exact { inner } = ordered_scan
            .try_pushdown_sort(&prefix)
            .expect("redundant sort pushdown")
        else {
            panic!("stronger ordering should exactly satisfy its prefix");
        };
        let prefix_scan = inner.downcast_ref::<KvScanExec>().expect("ordered scan");

        assert!(Arc::ptr_eq(
            &ordered_scan.properties,
            &prefix_scan.properties
        ));
        assert_eq!(
            prefix_scan
                .properties
                .output_ordering()
                .expect("output ordering")
                .len(),
            2
        );

        let SortOrderPushdownResult::Exact { inner } = scan
            .try_pushdown_sort(&prefix)
            .expect("prefix sort pushdown")
        else {
            panic!("primary-key prefix ordering should be exact");
        };
        let prefix_scan = inner.downcast_ref::<KvScanExec>().expect("ordered scan");
        let SortOrderPushdownResult::Exact { inner } = prefix_scan
            .try_pushdown_sort(&ordering)
            .expect("stronger sort pushdown")
        else {
            panic!("full primary-key ordering should be exact");
        };
        let stronger_scan = inner.downcast_ref::<KvScanExec>().expect("ordered scan");

        assert!(!Arc::ptr_eq(
            &prefix_scan.properties,
            &stronger_scan.properties
        ));
        assert_eq!(
            stronger_scan
                .properties
                .output_ordering()
                .expect("output ordering")
                .len(),
            2
        );
        assert_eq!(stronger_scan.fetch(), Some(2));
        assert_eq!(stronger_scan.scan_direction(), RangeMode::Forward);
    }

    #[tokio::test]
    async fn kv_scan_reverse_sort_pushdown_survives_limit_pushdown_first() {
        // Control the pass order that exposed the lost reverse pushdown.
        let schema = KvSchema::new(StoreClient::new("http://127.0.0.1:0").unprefixed())
            .table(
                "events",
                vec![TableColumnConfig::new("id", DataType::Int64, false)],
                vec!["id".to_string()],
                vec![],
            )
            .expect("schema");
        let ctx = SqlContext::builder(schema.store().clone())
            .configure_datafusion(|builder| builder.with_physical_optimizer_rules(vec![]))
            .build();
        ctx.register_schema(schema).expect("register");

        let plan = ctx
            .sql(
                "SELECT id FROM (SELECT id FROM events LIMIT 2) AS limited \
                 ORDER BY id DESC",
            )
            .await
            .expect("query")
            .create_physical_plan()
            .await
            .expect("physical plan");
        let plan = LimitPushdown::new()
            .optimize(plan, &ConfigOptions::new())
            .expect("limit pushdown");
        let sort = plan
            .downcast_ref::<SortExec>()
            .expect("sort should remain after limit pushdown");
        let scan = sort
            .input()
            .downcast_ref::<KvScanExec>()
            .expect("inner limit should be pushed into the scan");
        assert_eq!(scan.fetch(), Some(2));
        assert_eq!(scan.scan_direction(), RangeMode::Forward);
        assert!(scan.properties.output_ordering().is_none());

        let plan = PushdownSort::new()
            .optimize(plan, &ConfigOptions::new())
            .expect("sort pushdown");
        let scan = plan
            .downcast_ref::<KvScanExec>()
            .expect("unordered fetch must not prevent exact sort pushdown");
        assert_eq!(scan.fetch(), Some(2));
        assert_eq!(scan.scan_direction(), RangeMode::Reverse);
        assert!(scan.properties.output_ordering().is_some());
    }

    #[tokio::test]
    async fn kv_scan_activity_desc_order_pushes_reverse_range_limit() {
        let request_received = Arc::new(Notify::new());
        let release_second_chunk = Arc::new(Notify::new());
        let observed_limit = Arc::new(AtomicUsize::new(0));
        let observed_mode = Arc::new(AtomicUsize::new(usize::MAX));
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("account", DataType::UInt64, false),
                TableColumnConfig::new("height", DataType::UInt64, false),
                TableColumnConfig::new("index", DataType::UInt64, false),
                TableColumnConfig::new("role", DataType::UInt64, false),
            ],
            vec![
                "account".to_string(),
                "height".to_string(),
                "index".to_string(),
                "role".to_string(),
            ],
            vec![],
        )
        .expect("config");
        let model = TableModel::from_config(&config).expect("model");
        let encoded_row = (StoredRow {
            values: vec![None, None, None, None],
        })
        .encode()
        .to_vec();

        let receiver_key = encode_primary_key(
            model.table_prefix,
            &[
                &CellValue::UInt64(7),
                &CellValue::UInt64(9),
                &CellValue::UInt64(4),
                &CellValue::UInt64(1),
            ],
            &model,
        )
        .expect("receiver primary key");
        let sender_key = encode_primary_key(
            model.table_prefix,
            &[
                &CellValue::UInt64(7),
                &CellValue::UInt64(9),
                &CellValue::UInt64(4),
                &CellValue::UInt64(0),
            ],
            &model,
        )
        .expect("sender primary key");

        let first_frame = proto_range_entries_frame(vec![(receiver_key, encoded_row.clone())]);
        let second_frame = proto_range_entries_frame(vec![(sender_key, encoded_row)]);

        let harness = ObservedLimitRangeHarness {
            request_received: request_received.clone(),
            release_second_chunk: release_second_chunk.clone(),
            observed_limit: observed_limit.clone(),
            observed_mode: observed_mode.clone(),
            first_frame,
            second_frame,
        };
        let connect = ConnectRpcService::new(QueryServiceServer::new(harness))
            .with_compression(connect_compression_registry());
        let app = Router::new().fallback_service(connect);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test listener")
            .tap_io(set_tcp_nodelay);
        let url = format!("http://{}", listener.local_addr().expect("listener addr"));
        tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve test app");
        });

        let client = StoreClient::new(&url);
        let schema = KvSchema::new(client.unprefixed())
            .table(
                "tx_activity",
                vec![
                    TableColumnConfig::new("account", DataType::UInt64, false),
                    TableColumnConfig::new("height", DataType::UInt64, false),
                    TableColumnConfig::new("index", DataType::UInt64, false),
                    TableColumnConfig::new("role", DataType::UInt64, false),
                ],
                vec![
                    "account".to_string(),
                    "height".to_string(),
                    "index".to_string(),
                    "role".to_string(),
                ],
                vec![],
            )
            .expect("schema");
        let ctx = SqlContext::new(schema.store().clone());
        ctx.register_schema(schema).expect("register");

        let (batches, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                async {
                    ctx.sql(
                        "SELECT height, index, role \
                         FROM tx_activity \
                         WHERE account = 7 \
                         ORDER BY height DESC, index DESC, role DESC \
                         LIMIT 1",
                    )
                    .await
                    .expect("query")
                    .collect()
                    .await
                    .expect("collect")
                },
                async {
                    request_received.notified().await;
                    assert_eq!(
                        observed_mode.load(AtomicOrdering::SeqCst),
                        1,
                        "activity DESC primary-key order should use reverse range traversal"
                    );
                    assert_eq!(
                        observed_limit.load(AtomicOrdering::SeqCst),
                        1,
                        "activity DESC LIMIT should push the top-K limit to the range request"
                    );
                }
            )
        })
        .await
        .expect("activity DESC LIMIT query should not wait for a delayed second chunk");

        assert_eq!(
            batches.iter().map(|batch| batch.num_rows()).sum::<usize>(),
            1
        );
        release_second_chunk.notify_one();
    }

    #[tokio::test]
    async fn kv_scan_activity_mixed_order_does_not_push_range_limit() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state).await;
        let client = StoreClient::new(&base_url);

        let schema = KvSchema::new(client.unprefixed())
            .table(
                "tx_activity",
                vec![
                    TableColumnConfig::new("account", DataType::UInt64, false),
                    TableColumnConfig::new("height", DataType::UInt64, false),
                    TableColumnConfig::new("index", DataType::UInt64, false),
                    TableColumnConfig::new("role", DataType::UInt64, false),
                ],
                vec![
                    "account".to_string(),
                    "height".to_string(),
                    "index".to_string(),
                    "role".to_string(),
                ],
                vec![],
            )
            .expect("schema");
        let ctx = SqlContext::new(schema.store().clone());
        ctx.register_schema(schema).expect("register");

        let explain = physical_plan_text(
            &explain_plan_rows(
                &ctx,
                "SELECT height, index, role \
                 FROM tx_activity \
                 WHERE account = 7 \
                 ORDER BY height DESC, index DESC, role ASC \
                 LIMIT 1",
            )
            .await,
        );
        assert!(explain.contains("KvScanExec:"));
        assert!(
            explain.contains("KvScanExec: fetch=None"),
            "mixed direction order cannot be a bounded key-order scan:\n{explain}"
        );
        assert!(
            !explain.contains("KvScanExec: fetch=Some(1)"),
            "mixed direction order incorrectly pushed top-K into the scan:\n{explain}"
        );

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn kv_topk_sort_pushdown_with_scan_predicate() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state).await;
        let client = StoreClient::new(&base_url);

        let schema = KvSchema::new(client.unprefixed())
            .table(
                "tx_activity",
                vec![
                    TableColumnConfig::new("account", DataType::UInt64, false),
                    TableColumnConfig::new("height", DataType::UInt64, false),
                    TableColumnConfig::new("index", DataType::UInt64, false),
                    TableColumnConfig::new("role", DataType::UInt64, false),
                ],
                vec![
                    "account".to_string(),
                    "height".to_string(),
                    "index".to_string(),
                    "role".to_string(),
                ],
                vec![],
            )
            .expect("schema");
        let ctx = SqlContext::new(schema.store().clone());
        ctx.register_schema(schema).expect("register");

        let explain = physical_plan_text(
            &explain_plan_rows(
                &ctx,
                "SELECT height, index, role \
                 FROM tx_activity \
                 WHERE account = 7 AND height + 0 > 1 \
                 ORDER BY height DESC, index DESC, role DESC \
                 LIMIT 1",
            )
            .await,
        );
        assert!(
            explain.contains("KvScanExec: fetch=Some(1), direction=Some(Reverse)"),
            "{explain}"
        );
        assert!(
            explain.contains("exact=false, row_recheck=true"),
            "{explain}"
        );
        assert!(!explain.contains("FilterExec"), "{explain}");

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn kv_topk_reverse_scan_keeps_reading_after_later_pk_filter_rejects_first_key() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state).await;
        let client = StoreClient::new(&base_url);

        let schema = KvSchema::new(client.unprefixed())
            .table(
                "tx_activity",
                vec![
                    TableColumnConfig::new("account", DataType::UInt64, false),
                    TableColumnConfig::new("height", DataType::UInt64, false),
                    TableColumnConfig::new("index", DataType::UInt64, false),
                    TableColumnConfig::new("role", DataType::UInt64, false),
                ],
                vec![
                    "account".to_string(),
                    "height".to_string(),
                    "index".to_string(),
                    "role".to_string(),
                ],
                vec![],
            )
            .expect("schema");
        let mut writer = schema.batch_writer();
        writer
            .insert(
                "tx_activity",
                vec![
                    CellValue::UInt64(8),
                    CellValue::UInt64(0),
                    CellValue::UInt64(0),
                    CellValue::UInt64(0),
                ],
            )
            .expect("non-matching higher key");
        writer
            .insert(
                "tx_activity",
                vec![
                    CellValue::UInt64(7),
                    CellValue::UInt64(9),
                    CellValue::UInt64(4),
                    CellValue::UInt64(1),
                ],
            )
            .expect("matching lower key");
        writer.flush().await.expect("seed rows");

        let ctx = SqlContext::new(schema.store().clone());
        ctx.register_schema(schema).expect("register");
        let sql = "SELECT account, height \
                   FROM tx_activity \
                   WHERE account >= 7 AND height = 9 \
                   ORDER BY account DESC \
                   LIMIT 1";
        let explain = physical_plan_text(&explain_plan_rows(&ctx, sql).await);
        assert!(
            explain.contains("KvScanExec: fetch=Some(1), direction=Some(Reverse)"),
            "test must exercise reverse top-K scan pushdown:\n{explain}"
        );

        let batches = ctx
            .sql(sql)
            .await
            .expect("query")
            .collect()
            .await
            .expect("collect");
        assert_eq!(
            batches.iter().map(|batch| batch.num_rows()).sum::<usize>(),
            1
        );
        let batch = batches
            .iter()
            .find(|batch| batch.num_rows() > 0)
            .expect("non-empty result batch");
        assert_eq!(
            ScalarValue::try_from_array(batch.column(0), 0).expect("account scalar"),
            ScalarValue::UInt64(Some(7))
        );
        assert_eq!(
            ScalarValue::try_from_array(batch.column(1), 0).expect("height scalar"),
            ScalarValue::UInt64(Some(9))
        );

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn kv_topk_reverse_scan_orders_multiple_primary_key_ranges() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state.clone()).await;
        let client = StoreClient::new(&base_url);

        let schema = KvSchema::new(client.unprefixed())
            .table(
                "events",
                vec![TableColumnConfig::new("id", DataType::Int64, false)],
                vec!["id".to_string()],
                vec![],
            )
            .expect("schema");
        let mut writer = schema.batch_writer();
        for id in [1, 3, 10, 20] {
            writer
                .insert("events", vec![CellValue::Int64(id)])
                .expect("row");
        }
        writer.flush().await.expect("seed rows");

        let ctx = SqlContext::new(schema.store().clone());
        ctx.register_schema(schema).expect("register");
        let sql = "SELECT id \
                   FROM events \
                   WHERE id IN (3, 20, 1, 10) \
                   ORDER BY id DESC \
                   LIMIT 3";
        let explain = physical_plan_text(&explain_plan_rows(&ctx, sql).await);
        assert!(
            explain.contains("KvScanExec: fetch=Some(3), direction=Some(Reverse)"),
            "test must exercise reverse top-K scan pushdown over IN ranges:\n{explain}"
        );

        state.range_calls.store(0, AtomicOrdering::SeqCst);
        let batches = ctx
            .sql(sql)
            .await
            .expect("query")
            .collect()
            .await
            .expect("collect");
        assert_eq!(collect_i64_column(&batches, 0), vec![20, 10, 3]);
        assert_eq!(
            state.range_calls.load(AtomicOrdering::SeqCst),
            0,
            "point sets use GetMany"
        );

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn kv_topk_reverse_scan_applies_offset_over_multiple_primary_key_ranges() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state.clone()).await;
        let client = StoreClient::new(&base_url);

        let schema = KvSchema::new(client.unprefixed())
            .table(
                "events",
                vec![TableColumnConfig::new("id", DataType::Int64, false)],
                vec!["id".to_string()],
                vec![],
            )
            .expect("schema");
        let mut writer = schema.batch_writer();
        for id in [1, 3, 10, 20] {
            writer
                .insert("events", vec![CellValue::Int64(id)])
                .expect("row");
        }
        writer.flush().await.expect("seed rows");

        let ctx = SqlContext::new(schema.store().clone());
        ctx.register_schema(schema).expect("register");
        let sql = "SELECT id \
                   FROM events \
                   WHERE id IN (3, 20, 1, 10) \
                   ORDER BY id DESC \
                   LIMIT 2 OFFSET 1";
        let explain = physical_plan_text(&explain_plan_rows(&ctx, sql).await);
        assert!(
            explain.contains("KvScanExec: fetch=Some(3), direction=Some(Reverse)"),
            "OFFSET requires fetching offset + limit rows from the reverse scan:\n{explain}"
        );

        state.range_calls.store(0, AtomicOrdering::SeqCst);
        let batches = ctx
            .sql(sql)
            .await
            .expect("query")
            .collect()
            .await
            .expect("collect");
        assert_eq!(collect_i64_column(&batches, 0), vec![10, 3]);
        assert_eq!(
            state.range_calls.load(AtomicOrdering::SeqCst),
            0,
            "point sets use GetMany"
        );

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn kv_scan_sort_pushdown_preserves_nested_limits() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state).await;
        let client = StoreClient::new(&base_url);
        let schema = KvSchema::new(client.unprefixed())
            .table(
                "events",
                vec![TableColumnConfig::new("id", DataType::Int64, false)],
                vec!["id".to_string()],
                vec![],
            )
            .expect("schema");
        let mut writer = schema.batch_writer();
        for id in [1, 2, 3, 4] {
            writer
                .insert("events", vec![CellValue::Int64(id)])
                .expect("row");
        }
        writer.flush().await.expect("seed rows");

        let ctx = SqlContext::new(schema.store().clone());
        ctx.register_schema(schema).expect("register");

        // Without an inner ORDER BY, LIMIT constrains the row count but not the selected rows.
        for (outer, limit, expected_len) in [("DESC", 1, 1), ("ASC", 1, 1), ("ASC", 5, 2)] {
            let sql = format!(
                "SELECT id FROM (SELECT id FROM events LIMIT 2) AS limited \
                 ORDER BY id {outer} LIMIT {limit}"
            );
            let batches = ctx
                .sql(&sql)
                .await
                .expect("query")
                .collect()
                .await
                .expect("collect");
            let values = collect_i64_column(&batches, 0);
            assert_eq!(values.len(), expected_len, "{sql}");
            assert!(
                values.iter().all(|id| (1..=4).contains(id)),
                "query returned a row outside the source: {sql}: {values:?}"
            );
            assert!(
                values.windows(2).all(|pair| match outer {
                    "ASC" => pair[0] <= pair[1],
                    "DESC" => pair[0] >= pair[1],
                    _ => unreachable!("test only supplies supported ordering"),
                }),
                "query did not respect its outer ordering: {sql}: {values:?}"
            );
        }

        for (inner, outer, limit, expected) in [
            ("ASC", "DESC", 1, vec![2]),
            ("DESC", "ASC", 1, vec![3]),
            ("ASC", "ASC", 5, vec![1, 2]),
            ("DESC", "DESC", 5, vec![4, 3]),
        ] {
            let sql = format!(
                "SELECT id FROM \
                 (SELECT id FROM events ORDER BY id {inner} LIMIT 2) AS limited \
                 ORDER BY id {outer} LIMIT {limit}"
            );
            let plan = ctx
                .sql(&sql)
                .await
                .expect("query")
                .create_physical_plan()
                .await
                .expect("physical plan");

            // Reapplying sort pushdown must preserve the rows selected by the inner limit.
            let plan = PushdownSort::new()
                .optimize(plan, &ConfigOptions::new())
                .expect("sort pushdown");
            let batches = datafusion::physical_plan::collect(plan, ctx.datafusion().task_ctx())
                .await
                .expect("collect");
            assert_eq!(collect_i64_column(&batches, 0), expected, "{sql}");
        }

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn kv_scan_impossible_utf8_primary_key_equality_skips_scan() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state.clone()).await;
        let client = StoreClient::new(&base_url);

        let schema = KvSchema::new(client.unprefixed())
            .table(
                "items",
                vec![TableColumnConfig::new("id", DataType::Utf8, false)],
                vec!["id".to_string()],
                vec![],
            )
            .expect("schema");
        let mut writer = schema.batch_writer();
        writer
            .insert("items", vec![CellValue::Utf8("present".to_string())])
            .expect("row");
        writer.flush().await.expect("seed rows");

        let ctx = SqlContext::new(schema.store().clone());
        ctx.register_schema(schema).expect("register");

        let oversized = "a".repeat(
            primary_key_prefix(0)
                .expect("primary-key prefix")
                .max_payload_len(),
        );
        let sql = format!("SELECT id FROM items WHERE id = '{oversized}'");

        state.range_calls.store(0, AtomicOrdering::SeqCst);
        let batches = ctx
            .sql(&sql)
            .await
            .expect("query")
            .collect()
            .await
            .expect("collect");
        assert_eq!(
            batches.iter().map(|batch| batch.num_rows()).sum::<usize>(),
            0,
            "an unencodable PK equality can never match any row"
        );
        assert_eq!(
            state.range_calls.load(AtomicOrdering::SeqCst),
            0,
            "an impossible PK equality must not issue a range scan"
        );

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn kv_scan_index_lookup_limit_counts_rows_after_residual_filtering() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state).await;
        let schema = KvSchema::new(StoreClient::new(&base_url).unprefixed())
            .table(
                "orders",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("status", DataType::Utf8, false),
                    TableColumnConfig::new("amount_cents", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![IndexSpec::new("status_idx", vec!["status".to_string()]).expect("index")],
            )
            .expect("schema");
        let mut writer = schema.batch_writer();
        for (id, amount) in [(1, 20), (2, 0), (3, 10), (4, 20)] {
            writer
                .insert(
                    "orders",
                    vec![
                        CellValue::Int64(id),
                        CellValue::Utf8("open".to_string()),
                        CellValue::Int64(amount),
                    ],
                )
                .expect("row");
        }
        writer.flush().await.expect("seed rows");

        let ctx = SqlContext::new(schema.store().clone());
        ctx.register_schema(schema).expect("register");
        // The two-row index frames contain one matching row followed by a rejection,
        // then a row whose residual predicate can either fail or satisfy the limit
        for minimum in [20, 10] {
            let mut plan = ctx
                .sql(&format!(
                    "SELECT id FROM orders WHERE status = 'open' AND amount_cents >= {minimum} LIMIT 2"
                ))
                .await
                .expect("query")
                .create_physical_plan()
                .await
                .expect("physical plan");
            // Read the scan directly so an outer limit cannot hide excess output
            while let Some(child) = plan.children().first() {
                plan = (*child).clone();
            }
            assert!(plan.downcast_ref::<KvScanExec>().is_some());
            assert_eq!(plan.fetch(), Some(2));
            let batches = datafusion::physical_plan::collect(plan, ctx.datafusion().task_ctx())
                .await
                .expect("collect scan");
            let mut ids = collect_i64_column(&batches, 0);
            ids.sort_unstable();
            assert_eq!(ids.len(), 2, "minimum {minimum}: {ids:?}");
            if minimum == 20 {
                assert_eq!(ids, vec![1, 4]);
            } else {
                assert!(ids.iter().all(|id| [1, 3, 4].contains(id)));
                assert_ne!(ids[0], ids[1]);
            }
        }
        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn zorder_covering_index_scan_filters_false_positive_morton_span_rows() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state).await;
        let client = StoreClient::new(&base_url);

        let schema = KvSchema::new(client.unprefixed())
            .table(
                "points",
                vec![
                    TableColumnConfig::new("x", DataType::Int64, false),
                    TableColumnConfig::new("y", DataType::Int64, false),
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("value", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![
                    IndexSpec::z_order("xy_z", vec!["x".to_string(), "y".to_string()])
                        .expect("valid")
                        .with_cover_columns(vec!["value".to_string()]),
                ],
            )
            .expect("schema");

        let mut writer = schema.batch_writer();
        for (x, y, id, value) in [
            (0, 2, 2, 20),
            (1, 1, 11, 110),
            (1, 2, 12, 120),
            (2, 1, 21, 210),
            (2, 2, 22, 220),
            (3, 0, 30, 300),
        ] {
            writer
                .insert(
                    "points",
                    vec![
                        CellValue::Int64(x),
                        CellValue::Int64(y),
                        CellValue::Int64(id),
                        CellValue::Int64(value),
                    ],
                )
                .expect("row");
        }
        writer.flush().await.expect("flush");

        let ctx = SqlContext::new(schema.store().clone());
        ctx.register_schema(schema).expect("register");

        let batches = ctx
            .sql(
                "SELECT id, value FROM points \
                 WHERE x >= 1 AND x <= 2 AND y >= 1 AND y <= 2 \
                 ORDER BY id",
            )
            .await
            .expect("query")
            .collect()
            .await
            .expect("collect");

        let mut rows = Vec::new();
        for batch in &batches {
            let ids = batch
                .column(0)
                .as_any()
                .downcast_ref::<Int64Array>()
                .expect("id int64");
            let values = batch
                .column(1)
                .as_any()
                .downcast_ref::<Int64Array>()
                .expect("value int64");
            for row_idx in 0..batch.num_rows() {
                rows.push((ids.value(row_idx), values.value(row_idx)));
            }
        }
        assert_eq!(rows, vec![(11, 110), (12, 120), (21, 210), (22, 220)]);

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn zorder_covering_scan_rechecks_mixed_width_fields_and_rejects_invalid_booleans() {
        let state = MockState {
            kv: Default::default(),
            range_calls: Default::default(),
            range_reduce_calls: Default::default(),
            sequence_number: Default::default(),
        };
        let (url, shutdown) = spawn_mock_server(state.clone()).await;
        let schema = KvSchema::new(StoreClient::new(&url).unprefixed())
            .table(
                "points",
                vec![
                    TableColumnConfig::new("x", DataType::Int64, false),
                    TableColumnConfig::new("flag", DataType::Boolean, false),
                    TableColumnConfig::new("id", DataType::Int64, false),
                ],
                vec!["id".into()],
                vec![IndexSpec::z_order("xf", vec!["x".into(), "flag".into()]).unwrap()],
            )
            .unwrap();
        let row = |x, flag, id| {
            vec![
                CellValue::Int64(x),
                CellValue::Boolean(flag),
                CellValue::Int64(id),
            ]
        };
        let mut writer = schema.batch_writer();
        for (x, flag, id) in [
            (-3, true, 10),
            (-2, true, 11),
            (-1, true, 12),
            (0, false, 13),
            (1, true, 14),
            (2, false, 15),
            (3, true, 16),
        ] {
            writer.insert("points", row(x, flag, id)).unwrap();
        }
        writer.flush().await.unwrap();
        {
            let table = &schema.tables()[0].1;
            let spec = &table.index_specs[0];
            let key_for = |x, flag, id| {
                encode_secondary_index_key(
                    table.model.table_prefix,
                    spec,
                    &table.model,
                    &KvRow {
                        values: row(x, flag, id),
                    },
                )
                .unwrap()
            };
            let mut entries = state.kv.lock().unwrap();
            // Leave only index entries so a fallback to primary rows cannot satisfy the query.
            entries.retain(|key, _| spec.prefix.matches(key));
            let valid = key_for(-1, true, 12);
            let value = entries.remove(&valid).unwrap();
            // The x-only scan visits ID 10. Give it an in-range payload so only the
            // predicate on the packed x field can reject its out-of-range key.
            *entries.get_mut(&key_for(-3, true, 10)).unwrap() = value.clone();
            let mut invalid = valid.to_vec();
            // In (x, flag), bit 6 of the flag is bit 13 of the packed tuple.
            // Change its byte from 0x01 to 0x03 while retaining its covering payload.
            invalid[spec.prefix.len() + 1] |= 0x04;
            entries.insert(invalid.into(), value);
        }

        let ctx = SqlContext::new(schema.store().clone());
        ctx.register_schema(schema).unwrap();
        for (filter, expected) in [
            ("", &[11, 13, 14, 15][..]),
            (" AND flag = true", &[11, 14]),
            (" AND flag = false", &[13, 15]),
        ] {
            let sql = format!("SELECT id FROM points WHERE x BETWEEN -2 AND 2{filter} ORDER BY id");
            let plan = physical_plan_text(&explain_plan_rows(&ctx, &sql).await);
            assert!(plan.contains("mode=secondary_index(xf, z_order)"), "{plan}");
            let batches = ctx.sql(&sql).await.unwrap().collect().await.unwrap();
            assert_eq!(collect_i64_column(&batches, 0), expected, "{sql}");
        }
        let _ = shutdown.send(());
    }

    #[tokio::test]
    async fn aggregate_pushdown_uses_range_reduce_for_supported_global_aggregates() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state.clone()).await;
        let client = StoreClient::new(&base_url);

        let schema = KvSchema::new(client.unprefixed())
            .table(
                "orders",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("status", DataType::Utf8, false),
                    TableColumnConfig::new("amount_cents", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![IndexSpec::new("status_idx", vec!["status".to_string()])
                    .expect("valid")
                    .with_cover_columns(vec!["amount_cents".to_string()])],
            )
            .expect("schema");

        let mut writer = schema.batch_writer();
        for (id, status, amount) in [
            (1, "open", 10),
            (2, "closed", 15),
            (3, "open", 30),
            (4, "closed", 40),
        ] {
            writer
                .insert(
                    "orders",
                    vec![
                        CellValue::Int64(id),
                        CellValue::Utf8(status.to_string()),
                        CellValue::Int64(amount),
                    ],
                )
                .expect("row");
        }
        writer.flush().await.expect("flush");

        let ctx = SqlContext::new(schema.store().clone());
        ctx.register_schema(schema).expect("register");

        state.range_calls.store(0, AtomicOrdering::SeqCst);
        state.range_reduce_calls.store(0, AtomicOrdering::SeqCst);

        let df = ctx
            .sql(
                "SELECT COUNT(*) AS row_count, SUM(amount_cents) AS total_cents, \
                 AVG(amount_cents) AS avg_cents \
                 FROM orders WHERE status = 'open'",
            )
            .await
            .expect("query");
        let batches = df.collect().await.expect("collect");

        assert_eq!(batches.len(), 1);
        let batch = &batches[0];
        let row_count = ScalarValue::try_from_array(batch.column(0), 0).expect("row_count scalar");
        let total = batch
            .column(1)
            .as_any()
            .downcast_ref::<Int64Array>()
            .expect("sum int64")
            .value(0);
        let avg = batch
            .column(2)
            .as_any()
            .downcast_ref::<Float64Array>()
            .expect("avg float64")
            .value(0);
        assert!(matches!(
            row_count,
            ScalarValue::UInt64(Some(2)) | ScalarValue::Int64(Some(2))
        ));
        assert_eq!(total, 40);
        assert_eq!(avg, 20.0);
        assert_eq!(state.range_calls.load(AtomicOrdering::SeqCst), 0);
        assert!(
            state.range_reduce_calls.load(AtomicOrdering::SeqCst) >= 1,
            "supported aggregate should use range reduction path"
        );

        let _ = shutdown_tx.send(());
    }

    /// Store `/v1/range` is inclusive on both ends; `id <= N` and `BETWEEN` must include the end key.
    #[tokio::test]
    async fn primary_key_inclusive_upper_bound_streaming_scan_uses_range() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state.clone()).await;
        let client = StoreClient::new(&base_url);

        let schema = KvSchema::new(client.unprefixed())
            .table(
                "inc_pk",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("amount", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![],
            )
            .expect("schema");

        let mut writer = schema.batch_writer();
        for id in 1i64..=5i64 {
            writer
                .insert(
                    "inc_pk",
                    vec![CellValue::Int64(id), CellValue::Int64(id * 100)],
                )
                .expect("row");
        }
        writer.flush().await.expect("flush");

        let ctx = SqlContext::new(schema.store().clone());
        ctx.register_schema(schema).expect("register");

        state.range_calls.store(0, AtomicOrdering::SeqCst);
        state.range_reduce_calls.store(0, AtomicOrdering::SeqCst);

        let batches = ctx
            .sql("SELECT id FROM inc_pk WHERE id <= 3 ORDER BY id")
            .await
            .expect("lte query")
            .collect()
            .await
            .expect("collect");
        let mut ids = Vec::new();
        for batch in &batches {
            let col = batch
                .column(0)
                .as_any()
                .downcast_ref::<Int64Array>()
                .expect("id");
            for i in 0..batch.num_rows() {
                ids.push(col.value(i));
            }
        }
        assert_eq!(ids, vec![1, 2, 3], "id <= 3 must include id 3");
        assert!(
            state.range_calls.load(AtomicOrdering::SeqCst) >= 1,
            "PK bounded scan should call range"
        );
        assert_eq!(
            state.range_reduce_calls.load(AtomicOrdering::SeqCst),
            0,
            "streaming scan must not use range_reduce"
        );

        state.range_calls.store(0, AtomicOrdering::SeqCst);
        state.range_reduce_calls.store(0, AtomicOrdering::SeqCst);

        let batches = ctx
            .sql("SELECT id FROM inc_pk WHERE id BETWEEN 2 AND 4 ORDER BY id")
            .await
            .expect("between query")
            .collect()
            .await
            .expect("collect");
        ids.clear();
        for batch in &batches {
            let col = batch
                .column(0)
                .as_any()
                .downcast_ref::<Int64Array>()
                .expect("id");
            for i in 0..batch.num_rows() {
                ids.push(col.value(i));
            }
        }
        assert_eq!(ids, vec![2, 3, 4], "BETWEEN must include both endpoints");
        assert!(state.range_calls.load(AtomicOrdering::SeqCst) >= 1);
        assert_eq!(state.range_reduce_calls.load(AtomicOrdering::SeqCst), 0);

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn primary_key_inclusive_upper_bound_scalar_aggregates_use_range_reduce() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state.clone()).await;
        let client = StoreClient::new(&base_url);

        let schema = KvSchema::new(client.unprefixed())
            .table(
                "inc_pk",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("amount", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![],
            )
            .expect("schema");

        let mut writer = schema.batch_writer();
        for id in 1i64..=5i64 {
            writer
                .insert(
                    "inc_pk",
                    vec![CellValue::Int64(id), CellValue::Int64(id * 100)],
                )
                .expect("row");
        }
        writer.flush().await.expect("flush");

        let ctx = SqlContext::new(schema.store().clone());
        ctx.register_schema(schema).expect("register");

        state.range_calls.store(0, AtomicOrdering::SeqCst);
        state.range_reduce_calls.store(0, AtomicOrdering::SeqCst);

        let batches = ctx
            .sql("SELECT COUNT(*) AS c, SUM(amount) AS s FROM inc_pk WHERE id <= 3")
            .await
            .expect("lte agg")
            .collect()
            .await
            .expect("collect");
        assert_eq!(batches.len(), 1);
        let batch = &batches[0];
        let c = ScalarValue::try_from_array(batch.column(0), 0).expect("count");
        assert!(
            matches!(
                c,
                ScalarValue::UInt64(Some(3)) | ScalarValue::Int64(Some(3))
            ),
            "count should include id=3"
        );
        assert_eq!(
            batch
                .column(1)
                .as_any()
                .downcast_ref::<Int64Array>()
                .expect("sum")
                .value(0),
            100 + 200 + 300
        );
        assert_eq!(state.range_calls.load(AtomicOrdering::SeqCst), 0);
        assert!(
            state.range_reduce_calls.load(AtomicOrdering::SeqCst) >= 1,
            "scalar aggregate on PK range should use range_reduce"
        );

        state.range_calls.store(0, AtomicOrdering::SeqCst);
        state.range_reduce_calls.store(0, AtomicOrdering::SeqCst);

        let batches = ctx
            .sql("SELECT SUM(amount) AS s FROM inc_pk WHERE id BETWEEN 2 AND 4")
            .await
            .expect("between agg")
            .collect()
            .await
            .expect("collect");
        assert_eq!(batches.len(), 1);
        let batch = &batches[0];
        assert_eq!(
            batch
                .column(0)
                .as_any()
                .downcast_ref::<Int64Array>()
                .expect("sum")
                .value(0),
            200 + 300 + 400
        );
        assert_eq!(state.range_calls.load(AtomicOrdering::SeqCst), 0);
        assert!(
            state.range_reduce_calls.load(AtomicOrdering::SeqCst) >= 1,
            "BETWEEN aggregate should use range_reduce"
        );

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn aggregate_pushdown_uses_zorder_index_with_worker_filter() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state.clone()).await;
        let client = StoreClient::new(&base_url);

        let schema = KvSchema::new(client.unprefixed())
            .table(
                "points",
                vec![
                    TableColumnConfig::new("x", DataType::Int64, false),
                    TableColumnConfig::new("y", DataType::Int64, false),
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("value", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![
                    IndexSpec::z_order("xy_z", vec!["x".to_string(), "y".to_string()])
                        .expect("valid")
                        .with_cover_columns(vec!["value".to_string()]),
                ],
            )
            .expect("schema");

        let mut writer = schema.batch_writer();
        for (x, y, id, value) in [
            (0, 2, 2, 20),
            (1, 1, 11, 110),
            (1, 2, 12, 120),
            (2, 1, 21, 210),
            (2, 2, 22, 220),
            (3, 0, 30, 300),
        ] {
            writer
                .insert(
                    "points",
                    vec![
                        CellValue::Int64(x),
                        CellValue::Int64(y),
                        CellValue::Int64(id),
                        CellValue::Int64(value),
                    ],
                )
                .expect("row");
        }
        writer.flush().await.expect("flush");

        let ctx = SqlContext::new(schema.store().clone());
        ctx.register_schema(schema).expect("register");

        state.range_calls.store(0, AtomicOrdering::SeqCst);
        state.range_reduce_calls.store(0, AtomicOrdering::SeqCst);

        let batches = ctx
            .sql(
                "SELECT COUNT(*) AS row_count, SUM(value) AS total_value \
                 FROM points \
                 WHERE x >= 1 AND x <= 2 AND y >= 1 AND y <= 2",
            )
            .await
            .expect("query")
            .collect()
            .await
            .expect("collect");

        assert_eq!(batches.len(), 1);
        let batch = &batches[0];
        let row_count = ScalarValue::try_from_array(batch.column(0), 0).expect("row_count scalar");
        let total = batch
            .column(1)
            .as_any()
            .downcast_ref::<Int64Array>()
            .expect("sum int64")
            .value(0);
        assert!(matches!(
            row_count,
            ScalarValue::UInt64(Some(4)) | ScalarValue::Int64(Some(4))
        ));
        assert_eq!(total, 660);
        assert_eq!(state.range_calls.load(AtomicOrdering::SeqCst), 0);
        assert!(
            state.range_reduce_calls.load(AtomicOrdering::SeqCst) >= 1,
            "z-order aggregate should use range reduction path"
        );

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn aggregate_pushdown_avg_merges_sum_and_count_across_multiple_ranges() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state.clone()).await;
        let client = StoreClient::new(&base_url);

        let schema = KvSchema::new(client.unprefixed())
            .table(
                "orders",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("status", DataType::Utf8, false),
                    TableColumnConfig::new("amount_cents", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![IndexSpec::new("status_idx", vec!["status".to_string()])
                    .expect("valid")
                    .with_cover_columns(vec!["amount_cents".to_string()])],
            )
            .expect("schema");

        let mut writer = schema.batch_writer();
        for (id, status, amount) in [
            (1, "open", 10),
            (2, "open", 20),
            (3, "closed", 100),
            (4, "pending", 1_000),
        ] {
            writer
                .insert(
                    "orders",
                    vec![
                        CellValue::Int64(id),
                        CellValue::Utf8(status.to_string()),
                        CellValue::Int64(amount),
                    ],
                )
                .expect("row");
        }
        writer.flush().await.expect("flush");

        let ctx = SqlContext::new(schema.store().clone());
        ctx.register_schema(schema).expect("register");

        state.range_calls.store(0, AtomicOrdering::SeqCst);
        state.range_reduce_calls.store(0, AtomicOrdering::SeqCst);

        let batches = ctx
            .sql(
                "SELECT AVG(amount_cents) AS avg_cents \
                 FROM orders \
                 WHERE status IN ('open', 'closed')",
            )
            .await
            .expect("query")
            .collect()
            .await
            .expect("collect");

        assert_eq!(batches.len(), 1);
        let batch = &batches[0];
        let avg = batch
            .column(0)
            .as_any()
            .downcast_ref::<Float64Array>()
            .expect("avg float64")
            .value(0);
        let expected = 130.0 / 3.0;
        assert!(
            (avg - expected).abs() < 1e-12,
            "AVG should merge SUM+COUNT across unequal-count ranges: got {avg}, expected {expected}"
        );
        assert_eq!(state.range_calls.load(AtomicOrdering::SeqCst), 0);
        assert_eq!(
            state.range_reduce_calls.load(AtomicOrdering::SeqCst),
            2,
            "status IN (...) should expand to two pushed reduction ranges"
        );

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn aggregate_pushdown_supports_filtered_global_aggregates() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state.clone()).await;
        let client = StoreClient::new(&base_url);

        let schema = KvSchema::new(client.unprefixed())
            .table(
                "orders",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("status", DataType::Utf8, false),
                    TableColumnConfig::new("amount_cents", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![IndexSpec::new("status_idx", vec!["status".to_string()])
                    .expect("valid")
                    .with_cover_columns(vec!["amount_cents".to_string()])],
            )
            .expect("schema");

        let mut writer = schema.batch_writer();
        for (id, status, amount) in [
            (1, "open", 10),
            (2, "closed", 15),
            (3, "open", 30),
            (4, "closed", 40),
        ] {
            writer
                .insert(
                    "orders",
                    vec![
                        CellValue::Int64(id),
                        CellValue::Utf8(status.to_string()),
                        CellValue::Int64(amount),
                    ],
                )
                .expect("row");
        }
        writer.flush().await.expect("flush");

        let ctx = SqlContext::new(schema.store().clone());
        ctx.register_schema(schema).expect("register");

        state.range_calls.store(0, AtomicOrdering::SeqCst);
        state.range_reduce_calls.store(0, AtomicOrdering::SeqCst);

        let query = "SELECT COUNT(*) FILTER (WHERE status = 'open') AS open_count, \
                            COUNT(*) FILTER (WHERE status = 'closed') AS closed_count, \
                            AVG(amount_cents) FILTER (WHERE status = 'closed') AS closed_avg \
                     FROM orders";
        let batches = ctx
            .sql(query)
            .await
            .expect("query")
            .collect()
            .await
            .expect("collect");

        assert_eq!(batches.len(), 1);
        let batch = &batches[0];
        assert_count_scalar(batch, 0, 0, 2);
        assert_count_scalar(batch, 1, 0, 2);
        let closed_avg = batch
            .column(2)
            .as_any()
            .downcast_ref::<Float64Array>()
            .expect("avg float64")
            .value(0);
        assert_eq!(closed_avg, 27.5);
        assert_eq!(state.range_calls.load(AtomicOrdering::SeqCst), 0);
        assert_eq!(
            state.range_reduce_calls.load(AtomicOrdering::SeqCst),
            2,
            "aggregates with matching filters should share reduction jobs"
        );

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn aggregate_pushdown_supports_case_filtered_global_aggregates() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state.clone()).await;
        let client = StoreClient::new(&base_url);

        let schema = KvSchema::new(client.unprefixed())
            .table(
                "orders",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("status", DataType::Utf8, false),
                    TableColumnConfig::new("amount_cents", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![IndexSpec::new("status_idx", vec!["status".to_string()])
                    .expect("valid")
                    .with_cover_columns(vec!["amount_cents".to_string()])],
            )
            .expect("schema");

        let mut writer = schema.batch_writer();
        for (id, status, amount) in [
            (1, "open", 10),
            (2, "closed", 15),
            (3, "open", 30),
            (4, "closed", 40),
        ] {
            writer
                .insert(
                    "orders",
                    vec![
                        CellValue::Int64(id),
                        CellValue::Utf8(status.to_string()),
                        CellValue::Int64(amount),
                    ],
                )
                .expect("row");
        }
        writer.flush().await.expect("flush");

        let ctx = SqlContext::new(schema.store().clone());
        ctx.register_schema(schema).expect("register");

        state.range_calls.store(0, AtomicOrdering::SeqCst);
        state.range_reduce_calls.store(0, AtomicOrdering::SeqCst);

        let query = "SELECT SUM(CASE status WHEN 'open' THEN amount_cents END) AS open_total, \
                            COUNT(CASE status WHEN 'closed' THEN 1 END) AS closed_count, \
                            AVG(CASE WHEN status = 'closed' THEN amount_cents END) AS closed_avg \
                     FROM orders";
        let batches = ctx
            .sql(query)
            .await
            .expect("query")
            .collect()
            .await
            .expect("collect");

        assert_eq!(batches.len(), 1);
        let batch = &batches[0];
        assert_eq!(
            ScalarValue::try_from_array(batch.column(0), 0).expect("sum scalar"),
            ScalarValue::Int64(Some(40))
        );
        assert_count_scalar(batch, 1, 0, 2);
        let closed_avg = batch
            .column(2)
            .as_any()
            .downcast_ref::<Float64Array>()
            .expect("avg float64")
            .value(0);
        assert_eq!(closed_avg, 27.5);
        assert_eq!(state.range_calls.load(AtomicOrdering::SeqCst), 0);
        assert_eq!(
            state.range_reduce_calls.load(AtomicOrdering::SeqCst),
            2,
            "matching CASE filters should share reduction jobs"
        );

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn aggregate_pushdown_supports_casted_group_and_aggregate_expressions() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state.clone()).await;
        let client = StoreClient::new(&base_url);

        let schema = KvSchema::new(client.unprefixed())
            .table(
                "orders",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("status", DataType::Utf8, false),
                    TableColumnConfig::new("amount_cents", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![IndexSpec::new("status_idx", vec!["status".to_string()])
                    .expect("valid")
                    .with_cover_columns(vec!["amount_cents".to_string()])],
            )
            .expect("schema");

        let mut writer = schema.batch_writer();
        for (id, status, amount) in [
            (1, "open", 10),
            (2, "open", 30),
            (3, "closed", 15),
            (4, "closed", 40),
        ] {
            writer
                .insert(
                    "orders",
                    vec![
                        CellValue::Int64(id),
                        CellValue::Utf8(status.to_string()),
                        CellValue::Int64(amount),
                    ],
                )
                .expect("row");
        }
        writer.flush().await.expect("flush");

        let ctx = SqlContext::new(schema.store().clone());
        ctx.register_schema(schema).expect("register");

        state.range_calls.store(0, AtomicOrdering::SeqCst);
        state.range_reduce_calls.store(0, AtomicOrdering::SeqCst);

        let batches = ctx
            .sql(
                "SELECT CAST(status AS VARCHAR) AS status_text, \
                        SUM(CAST(amount_cents AS DOUBLE)) AS total_cents \
                 FROM orders \
                 GROUP BY CAST(status AS VARCHAR) \
                 ORDER BY status_text",
            )
            .await
            .expect("query")
            .collect()
            .await
            .expect("collect");

        assert_eq!(batches.iter().map(|b| b.num_rows()).sum::<usize>(), 2);
        let batch = &batches[0];
        let status = ScalarValue::try_from_array(batch.column(0), 0).expect("status scalar");
        assert_eq!(scalar_to_string(&status).as_deref(), Some("closed"));
        let closed_total = batch
            .column(1)
            .as_any()
            .downcast_ref::<Float64Array>()
            .expect("sum float64")
            .value(0);
        let open_total = batch
            .column(1)
            .as_any()
            .downcast_ref::<Float64Array>()
            .expect("sum float64")
            .value(1);
        assert_eq!(closed_total, 55.0);
        assert_eq!(open_total, 40.0);
        assert_eq!(state.range_calls.load(AtomicOrdering::SeqCst), 0);
        assert!(
            state.range_reduce_calls.load(AtomicOrdering::SeqCst) >= 1,
            "casted grouped aggregates should stay on the reduction path"
        );

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn aggregate_pushdown_supports_computed_aggregate_inputs() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state.clone()).await;
        let client = StoreClient::new(&base_url);

        let schema = KvSchema::new(client.unprefixed())
            .table(
                "orders",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("price_cents", DataType::Int64, false),
                    TableColumnConfig::new("qty", DataType::Int64, false),
                    TableColumnConfig::new("duration_ms", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![],
            )
            .expect("schema");

        let mut writer = schema.batch_writer();
        for (id, price, qty, duration_ms) in [(1, 10, 2, 500), (2, 15, 3, 2500), (3, 7, 4, 1000)] {
            writer
                .insert(
                    "orders",
                    vec![
                        CellValue::Int64(id),
                        CellValue::Int64(price),
                        CellValue::Int64(qty),
                        CellValue::Int64(duration_ms),
                    ],
                )
                .expect("row");
        }
        writer.flush().await.expect("flush");

        let ctx = SqlContext::new(schema.store().clone());
        ctx.register_schema(schema).expect("register");

        state.range_calls.store(0, AtomicOrdering::SeqCst);
        state.range_reduce_calls.store(0, AtomicOrdering::SeqCst);

        let batches = ctx
            .sql(
                "SELECT SUM(price_cents * qty) AS total_revenue, \
                        AVG(duration_ms / 1e3) AS avg_seconds \
                 FROM orders",
            )
            .await
            .expect("query")
            .collect()
            .await
            .expect("collect");

        assert_eq!(batches.len(), 1);
        let batch = &batches[0];
        assert_eq!(
            ScalarValue::try_from_array(batch.column(0), 0).expect("sum scalar"),
            ScalarValue::Int64(Some(93))
        );
        let avg_seconds = batch
            .column(1)
            .as_any()
            .downcast_ref::<Float64Array>()
            .expect("avg float64")
            .value(0);
        assert!((avg_seconds - (4.0 / 3.0)).abs() < 1e-12);
        assert_eq!(state.range_calls.load(AtomicOrdering::SeqCst), 0);
        assert_eq!(
            state.range_reduce_calls.load(AtomicOrdering::SeqCst),
            1,
            "computed aggregate inputs should share one reduction job"
        );

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn aggregate_pushdown_supports_add_and_subtract_inputs() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state.clone()).await;
        let client = StoreClient::new(&base_url);

        let schema = KvSchema::new(client.unprefixed())
            .table(
                "orders",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("price_cents", DataType::Int64, false),
                    TableColumnConfig::new("fee_cents", DataType::Int64, false),
                    TableColumnConfig::new("discount_cents", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![],
            )
            .expect("schema");

        let mut writer = schema.batch_writer();
        for (id, price, fee, discount) in [(1, 10, 2, 1), (2, 15, 3, 4), (3, 7, 1, 2)] {
            writer
                .insert(
                    "orders",
                    vec![
                        CellValue::Int64(id),
                        CellValue::Int64(price),
                        CellValue::Int64(fee),
                        CellValue::Int64(discount),
                    ],
                )
                .expect("row");
        }
        writer.flush().await.expect("flush");

        let ctx = SqlContext::new(schema.store().clone());
        ctx.register_schema(schema).expect("register");

        state.range_calls.store(0, AtomicOrdering::SeqCst);
        state.range_reduce_calls.store(0, AtomicOrdering::SeqCst);

        let batches = ctx
            .sql(
                "SELECT SUM(price_cents + fee_cents) AS gross_plus_fee, \
                        SUM(price_cents - discount_cents) AS net_total \
                 FROM orders",
            )
            .await
            .expect("query")
            .collect()
            .await
            .expect("collect");

        assert_eq!(batches.len(), 1);
        let batch = &batches[0];
        assert_eq!(
            ScalarValue::try_from_array(batch.column(0), 0).expect("sum scalar"),
            ScalarValue::Int64(Some(38))
        );
        assert_eq!(
            ScalarValue::try_from_array(batch.column(1), 0).expect("sum scalar"),
            ScalarValue::Int64(Some(25))
        );
        assert_eq!(state.range_calls.load(AtomicOrdering::SeqCst), 0);
        assert_eq!(
            state.range_reduce_calls.load(AtomicOrdering::SeqCst),
            1,
            "add/sub aggregate inputs should share one reduction job"
        );

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn aggregate_pushdown_supports_case_filtered_computed_aggregates() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state.clone()).await;
        let client = StoreClient::new(&base_url);

        let schema = KvSchema::new(client.unprefixed())
            .table(
                "orders",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("status", DataType::Utf8, false),
                    TableColumnConfig::new("price_cents", DataType::Int64, false),
                    TableColumnConfig::new("qty", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![IndexSpec::new("status_idx", vec!["status".to_string()])
                    .expect("valid")
                    .with_cover_columns(vec!["price_cents".to_string(), "qty".to_string()])],
            )
            .expect("schema");

        let mut writer = schema.batch_writer();
        for (id, status, price, qty) in [
            (1, "open", 10, 2),
            (2, "closed", 99, 1),
            (3, "open", 15, 3),
            (4, "closed", 7, 4),
        ] {
            writer
                .insert(
                    "orders",
                    vec![
                        CellValue::Int64(id),
                        CellValue::Utf8(status.to_string()),
                        CellValue::Int64(price),
                        CellValue::Int64(qty),
                    ],
                )
                .expect("row");
        }
        writer.flush().await.expect("flush");

        let ctx = SqlContext::new(schema.store().clone());
        ctx.register_schema(schema).expect("register");

        state.range_calls.store(0, AtomicOrdering::SeqCst);
        state.range_reduce_calls.store(0, AtomicOrdering::SeqCst);

        let batches = ctx
            .sql(
                "SELECT SUM(CASE WHEN status = 'open' THEN price_cents * qty END) \
                 AS open_revenue \
                 FROM orders",
            )
            .await
            .expect("query")
            .collect()
            .await
            .expect("collect");

        assert_eq!(batches.len(), 1);
        let batch = &batches[0];
        assert_eq!(
            ScalarValue::try_from_array(batch.column(0), 0).expect("sum scalar"),
            ScalarValue::Int64(Some(65))
        );
        assert_eq!(state.range_calls.load(AtomicOrdering::SeqCst), 0);
        assert!(
            state.range_reduce_calls.load(AtomicOrdering::SeqCst) >= 1,
            "case-filtered computed aggregate should use reduction jobs"
        );

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn aggregate_pushdown_does_not_rewrite_sum_case_else_zero_semantics() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state.clone()).await;
        let client = StoreClient::new(&base_url);

        let schema = KvSchema::new(client.unprefixed())
            .table(
                "orders",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("region", DataType::Utf8, false),
                    TableColumnConfig::new("status", DataType::Utf8, false),
                    TableColumnConfig::new("amount_cents", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![IndexSpec::new("status_idx", vec!["status".to_string()])
                    .expect("valid")
                    .with_cover_columns(vec!["region".to_string(), "amount_cents".to_string()])],
            )
            .expect("schema");

        let mut writer = schema.batch_writer();
        for (id, region, status, amount) in [
            (1, "east", "open", 10),
            (2, "east", "closed", 20),
            (3, "west", "closed", 30),
        ] {
            writer
                .insert(
                    "orders",
                    vec![
                        CellValue::Int64(id),
                        CellValue::Utf8(region.to_string()),
                        CellValue::Utf8(status.to_string()),
                        CellValue::Int64(amount),
                    ],
                )
                .expect("row");
        }
        writer.flush().await.expect("flush");

        let ctx = SqlContext::new(schema.store().clone());
        ctx.register_schema(schema).expect("register");

        state.range_calls.store(0, AtomicOrdering::SeqCst);
        state.range_reduce_calls.store(0, AtomicOrdering::SeqCst);

        let batches = ctx
            .sql(
                "SELECT region, \
                        SUM(CASE WHEN status = 'open' THEN amount_cents ELSE 0 END) AS open_total \
                 FROM orders \
                 GROUP BY region \
                 ORDER BY region",
            )
            .await
            .expect("query")
            .collect()
            .await
            .expect("collect");

        assert_eq!(batches.iter().map(|b| b.num_rows()).sum::<usize>(), 2);
        let batch = &batches[0];
        assert_eq!(
            ScalarValue::try_from_array(batch.column(0), 0).expect("region scalar"),
            ScalarValue::Utf8(Some("east".to_string()))
        );
        assert_eq!(
            ScalarValue::try_from_array(batch.column(1), 0).expect("sum scalar"),
            ScalarValue::Int64(Some(10))
        );
        assert_eq!(
            ScalarValue::try_from_array(batch.column(0), 1).expect("region scalar"),
            ScalarValue::Utf8(Some("west".to_string()))
        );
        assert_eq!(
            ScalarValue::try_from_array(batch.column(1), 1).expect("sum scalar"),
            ScalarValue::Int64(Some(0))
        );
        assert_eq!(
            state.range_reduce_calls.load(AtomicOrdering::SeqCst),
            0,
            "SUM(CASE ... ELSE 0 END) must not push down because FILTER rewrite changes semantics"
        );

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn aggregate_pushdown_supports_computed_group_keys() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state.clone()).await;
        let client = StoreClient::new(&base_url);

        let schema = KvSchema::new(client.unprefixed())
            .table(
                "events",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("country", DataType::Utf8, false),
                    TableColumnConfig::new(
                        "occurred_at",
                        DataType::Timestamp(TimeUnit::Microsecond, None),
                        false,
                    ),
                    TableColumnConfig::new("amount_cents", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![],
            )
            .expect("schema");

        let day_micros = 86_400_000_000i64;
        let day0 = 1_700_000_000_000_000i64;
        let day1 = day0 + day_micros;
        let day0_bucket = day0.div_euclid(day_micros) * day_micros;
        let day1_bucket = day1.div_euclid(day_micros) * day_micros;
        let mut writer = schema.batch_writer();
        for (id, country, occurred_at, amount) in [
            (1, "East", day0 + 111, 10),
            (2, "east", day0 + 222, 30),
            (3, "West", day1 + 333, 7),
        ] {
            writer
                .insert(
                    "events",
                    vec![
                        CellValue::Int64(id),
                        CellValue::Utf8(country.to_string()),
                        CellValue::Timestamp(occurred_at),
                        CellValue::Int64(amount),
                    ],
                )
                .expect("row");
        }
        writer.flush().await.expect("flush");

        let ctx = SqlContext::new(schema.store().clone());
        ctx.register_schema(schema).expect("register");

        state.range_calls.store(0, AtomicOrdering::SeqCst);
        state.range_reduce_calls.store(0, AtomicOrdering::SeqCst);

        let batches = ctx
            .sql(
                "SELECT lower(country) AS country_norm, \
                        date_trunc('day', occurred_at) AS day_bucket, \
                        SUM(amount_cents) AS total_cents \
                 FROM events \
                 GROUP BY lower(country), date_trunc('day', occurred_at) \
                 ORDER BY country_norm, day_bucket",
            )
            .await
            .expect("query")
            .collect()
            .await
            .expect("collect");

        assert_eq!(batches.iter().map(|b| b.num_rows()).sum::<usize>(), 2);
        let batch = &batches[0];
        assert_eq!(
            scalar_to_string(
                &ScalarValue::try_from_array(batch.column(0), 0).expect("country scalar")
            )
            .as_deref(),
            Some("east")
        );
        assert_eq!(
            ScalarValue::try_from_array(batch.column(1), 0).expect("day scalar"),
            ScalarValue::TimestampMicrosecond(Some(day0_bucket), None)
        );
        assert_eq!(
            ScalarValue::try_from_array(batch.column(2), 0).expect("sum scalar"),
            ScalarValue::Int64(Some(40))
        );
        assert_eq!(
            scalar_to_string(
                &ScalarValue::try_from_array(batch.column(0), 1).expect("country scalar")
            )
            .as_deref(),
            Some("west")
        );
        assert_eq!(
            ScalarValue::try_from_array(batch.column(1), 1).expect("day scalar"),
            ScalarValue::TimestampMicrosecond(Some(day1_bucket), None)
        );
        assert_eq!(
            ScalarValue::try_from_array(batch.column(2), 1).expect("sum scalar"),
            ScalarValue::Int64(Some(7))
        );
        assert_eq!(state.range_calls.load(AtomicOrdering::SeqCst), 0);
        assert!(
            state.range_reduce_calls.load(AtomicOrdering::SeqCst) >= 1,
            "computed group keys should use grouped reduction path"
        );

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn aggregate_pushdown_supports_group_by_queries() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state.clone()).await;
        let client = StoreClient::new(&base_url);

        let schema = KvSchema::new(client.unprefixed())
            .table(
                "orders",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("status", DataType::Utf8, false),
                    TableColumnConfig::new("amount_cents", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![IndexSpec::new("status_idx", vec!["status".to_string()])
                    .expect("valid")
                    .with_cover_columns(vec!["amount_cents".to_string()])],
            )
            .expect("schema");

        let mut writer = schema.batch_writer();
        for (id, status, amount) in [
            (1, "open", 10),
            (2, "open", 30),
            (3, "closed", 15),
            (4, "closed", 40),
        ] {
            writer
                .insert(
                    "orders",
                    vec![
                        CellValue::Int64(id),
                        CellValue::Utf8(status.to_string()),
                        CellValue::Int64(amount),
                    ],
                )
                .expect("row");
        }
        writer.flush().await.expect("flush");

        let ctx = SqlContext::new(schema.store().clone());
        ctx.register_schema(schema).expect("register");

        state.range_calls.store(0, AtomicOrdering::SeqCst);
        state.range_reduce_calls.store(0, AtomicOrdering::SeqCst);

        let batches = ctx
            .sql(
                "SELECT status, COUNT(*) AS row_count, SUM(amount_cents) AS total_cents \
                 FROM orders GROUP BY status ORDER BY status",
            )
            .await
            .expect("query")
            .collect()
            .await
            .expect("collect");

        assert_eq!(batches.iter().map(|b| b.num_rows()).sum::<usize>(), 2);
        let batch = &batches[0];
        assert_eq!(
            ScalarValue::try_from_array(batch.column(0), 0).expect("status scalar"),
            ScalarValue::Utf8(Some("closed".to_string()))
        );
        assert_count_scalar(batch, 1, 0, 2);
        assert_eq!(
            ScalarValue::try_from_array(batch.column(2), 0).expect("sum scalar"),
            ScalarValue::Int64(Some(55))
        );
        assert_eq!(
            ScalarValue::try_from_array(batch.column(0), 1).expect("status scalar"),
            ScalarValue::Utf8(Some("open".to_string()))
        );
        assert_count_scalar(batch, 1, 1, 2);
        assert_eq!(
            ScalarValue::try_from_array(batch.column(2), 1).expect("sum scalar"),
            ScalarValue::Int64(Some(40))
        );
        assert_eq!(state.range_calls.load(AtomicOrdering::SeqCst), 0);
        assert_eq!(
            state.range_reduce_calls.load(AtomicOrdering::SeqCst),
            1,
            "grouped aggregates should share one reduction job"
        );

        let _ = shutdown_tx.send(());
    }

    async fn aggregate_test_context() -> (SqlContext, MockState, oneshot::Sender<()>) {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state.clone()).await;
        let schema = KvSchema::new(StoreClient::new(&base_url).unprefixed())
            .table(
                "orders",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("status", DataType::Utf8, false),
                    TableColumnConfig::new("amount_cents", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![],
            )
            .expect("schema");
        let mut writer = schema.batch_writer();
        for (id, status, amount) in [
            (1, "open", 10),
            (2, "open", 30),
            (3, "closed", 15),
            (4, "closed", 40),
        ] {
            writer
                .insert(
                    "orders",
                    vec![
                        CellValue::Int64(id),
                        CellValue::Utf8(status.to_string()),
                        CellValue::Int64(amount),
                    ],
                )
                .expect("row");
        }
        writer.flush().await.expect("flush");
        let ctx = SqlContext::builder(schema.store().clone())
            .with_config(SessionConfig::new().with_batch_size(2))
            .build();
        ctx.register_schema(schema).expect("register");
        (ctx, state, shutdown_tx)
    }

    #[tokio::test]
    async fn aggregate_pushdown_preserves_unaliased_output_schema() {
        let (ctx, state, shutdown_tx) = aggregate_test_context().await;
        for (sql, expected) in [
            ("SELECT SUM(amount_cents) FROM orders", vec![95]),
            (
                "SELECT status, SUM(amount_cents) FROM orders GROUP BY status ORDER BY status",
                vec![55, 40],
            ),
        ] {
            let df = ctx.sql(sql).await.expect("query");
            let original_schema = df.schema().as_arrow().clone();
            state.range_calls.store(0, AtomicOrdering::SeqCst);
            state.range_reduce_calls.store(0, AtomicOrdering::SeqCst);
            let batches = df.collect().await.expect("collect");
            let mut sums = Vec::new();
            for batch in batches {
                assert_eq!(batch.schema().as_ref(), &original_schema);
                for row in 0..batch.num_rows() {
                    sums.push(
                        ScalarValue::try_from_array(batch.column(batch.num_columns() - 1), row)
                            .expect("sum"),
                    );
                }
            }
            assert_eq!(
                sums,
                expected
                    .into_iter()
                    .map(|value| ScalarValue::Int64(Some(value)))
                    .collect::<Vec<_>>()
            );
            assert_eq!(state.range_calls.load(AtomicOrdering::SeqCst), 0);
            assert!(state.range_reduce_calls.load(AtomicOrdering::SeqCst) > 0);
        }
        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn aggregate_pushdown_preserves_dotted_aliases() {
        let (ctx, state, shutdown_tx) = aggregate_test_context().await;
        let rows = ctx
            .sql("SELECT * FROM orders")
            .await
            .expect("rows")
            .collect()
            .await
            .expect("collect rows");
        let native = DataFusionSessionContext::new();
        native
            .register_table(
                "orders",
                Arc::new(
                    datafusion::datasource::MemTable::try_new(rows[0].schema(), vec![rows])
                        .expect("native table"),
                ),
            )
            .expect("register native table");

        let mut failures = Vec::new();
        for aggregate in [
            sum(col("amount_cents")).alias("orders.status"),
            sum(col("amount_cents")).alias_qualified(Some("totals"), "status"),
        ] {
            let mut expected_rows = Vec::new();
            for (session, pushed) in [(&native, false), (ctx.datafusion(), true)] {
                let df = session
                    .table("orders")
                    .await
                    .expect("table")
                    .aggregate(vec![col("orders.status")], vec![aggregate.clone()])
                    .expect("valid aggregate");
                let original_schema = df.schema().clone();
                state.range_calls.store(0, AtomicOrdering::SeqCst);
                state.range_reduce_calls.store(0, AtomicOrdering::SeqCst);
                let plan = match df.clone().into_optimized_plan() {
                    Ok(plan) => plan,
                    Err(error) => {
                        failures.push(format!("{aggregate}: {error}"));
                        continue;
                    }
                };
                assert_eq!(
                    plan.schema().iter().collect::<Vec<_>>(),
                    original_schema.iter().collect::<Vec<_>>()
                );
                let batches = df.collect().await.expect("collect aggregate");
                let mut rows = Vec::new();
                for batch in batches {
                    assert_eq!(batch.schema().as_ref(), original_schema.as_arrow());
                    for row in 0..batch.num_rows() {
                        rows.push((
                            scalar_to_string(
                                &ScalarValue::try_from_array(batch.column(0), row).expect("status"),
                            )
                            .expect("status string"),
                            ScalarValue::try_from_array(batch.column(1), row).expect("sum"),
                        ));
                    }
                }
                rows.sort_by(|left, right| left.0.cmp(&right.0));
                let filtered = session
                    .execute_logical_plan(plan.clone())
                    .await
                    .expect("optimized aggregate")
                    .filter(
                        Expr::Column(datafusion::common::Column::from(
                            original_schema.qualified_field(0),
                        ))
                        .eq(datafusion::prelude::lit("open")),
                    )
                    .expect("filter group output")
                    .collect()
                    .await
                    .expect("collect filtered aggregate");
                let filtered_sums = filtered
                    .iter()
                    .flat_map(|batch| {
                        (0..batch.num_rows()).map(|row| {
                            ScalarValue::try_from_array(batch.column(1), row).expect("filtered sum")
                        })
                    })
                    .collect::<Vec<_>>();
                assert_eq!(filtered_sums, vec![ScalarValue::Int64(Some(40))]);
                if pushed {
                    assert_eq!(rows, expected_rows);
                    assert_eq!(state.range_calls.load(AtomicOrdering::SeqCst), 0);
                    assert!(state.range_reduce_calls.load(AtomicOrdering::SeqCst) > 0);

                    let projected = ctx
                        .datafusion()
                        .execute_logical_plan(plan)
                        .await
                        .expect("optimized aggregate")
                        .select([Expr::Column(datafusion::common::Column::from(
                            original_schema.qualified_field(1),
                        ))])
                        .expect("project aggregate output")
                        .collect()
                        .await
                        .expect("collect projected aggregate");
                    let mut sums = projected
                        .iter()
                        .flat_map(|batch| {
                            (0..batch.num_rows()).map(|row| {
                                ScalarValue::try_from_array(batch.column(0), row).expect("sum")
                            })
                        })
                        .collect::<Vec<_>>();
                    sums.sort_by(|left, right| left.partial_cmp(right).expect("comparable sums"));
                    assert_eq!(
                        sums,
                        vec![ScalarValue::Int64(Some(40)), ScalarValue::Int64(Some(55))]
                    );
                    assert_eq!(state.range_calls.load(AtomicOrdering::SeqCst), 0);
                } else {
                    expected_rows = rows;
                }
            }
        }
        let _ = shutdown_tx.send(());
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    #[tokio::test]
    async fn kv_scan_preserves_row_counts_without_projected_columns() {
        let (ctx, state, shutdown_tx) = aggregate_test_context().await;
        let native = DataFusionSessionContext::new_with_config(ctx.datafusion().copied_config());
        let table = ctx.table_provider("orders").await.expect("table");
        native
            .register_table("orders", table)
            .expect("register native fallback");
        for (sql, count) in [
            ("SELECT COUNT(*) FROM orders AS o", 4),
            ("SELECT COUNT(*) AS total FROM orders AS o", 4),
            ("SELECT COUNT(1) FROM orders AS o", 4),
            (
                "SELECT COUNT(*) FROM (SELECT id FROM orders LIMIT 3) AS limited",
                3,
            ),
            ("SELECT COUNT(*) FROM orders AS o WHERE id < 0", 0),
        ] {
            let batches = native
                .sql(sql)
                .await
                .expect("count query")
                .collect()
                .await
                .expect("collect count");
            assert_eq!(
                batches.iter().map(|batch| batch.num_rows()).sum::<usize>(),
                1
            );
            assert_count_scalar(&batches[0], 0, 0, count);
        }
        assert!(state.range_calls.load(AtomicOrdering::SeqCst) > 0);
        assert_eq!(state.range_reduce_calls.load(AtomicOrdering::SeqCst), 0);
        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn aggregate_pushdown_preserves_row_counts_without_projected_columns() {
        let (ctx, state, shutdown_tx) = aggregate_test_context().await;
        for (sql, count) in [
            ("SELECT SUM(amount_cents) AS total FROM orders", 1),
            (
                "SELECT status, SUM(amount_cents) AS total FROM orders GROUP BY status",
                2,
            ),
        ] {
            let plan = ctx
                .sql(sql)
                .await
                .expect("aggregate query")
                .into_optimized_plan()
                .expect("optimize aggregate");
            state.range_calls.store(0, AtomicOrdering::SeqCst);
            state.range_reduce_calls.store(0, AtomicOrdering::SeqCst);
            let batches = ctx
                .datafusion()
                .execute_logical_plan(plan)
                .await
                .expect("optimized query")
                .select(Vec::<Expr>::new())
                .expect("empty projection")
                .collect()
                .await
                .expect("collect empty projection");
            assert!(batches.iter().all(|batch| batch.num_columns() == 0));
            assert_eq!(
                batches.iter().map(|batch| batch.num_rows()).sum::<usize>(),
                count
            );
            assert_eq!(state.range_calls.load(AtomicOrdering::SeqCst), 0);
            assert!(state.range_reduce_calls.load(AtomicOrdering::SeqCst) > 0);
        }
        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn aggregate_pushdown_supports_unaliased_aggregate_columns() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state.clone()).await;
        let client = StoreClient::new(&base_url);

        let schema = KvSchema::new(client.unprefixed())
            .table(
                "orders",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("status", DataType::Utf8, false),
                    TableColumnConfig::new("amount_cents", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![IndexSpec::new("status_idx", vec!["status".to_string()])
                    .expect("valid")
                    .with_cover_columns(vec!["amount_cents".to_string()])],
            )
            .expect("schema");

        let mut writer = schema.batch_writer();
        for (id, status, amount) in [(1, "open", 10), (2, "open", 30), (3, "closed", 15)] {
            writer
                .insert(
                    "orders",
                    vec![
                        CellValue::Int64(id),
                        CellValue::Utf8(status.to_string()),
                        CellValue::Int64(amount),
                    ],
                )
                .expect("row");
        }
        writer.flush().await.expect("flush");

        let ctx = SqlContext::new(schema.store().clone());
        ctx.register_schema(schema).expect("register");

        // Without an alias the optimizer drops the identity projection above the
        // aggregate, so the pushdown rewrite becomes the plan root and must
        // reproduce the aggregate's output qualifiers exactly to plan at all.
        let grouped_sql =
            "SELECT status, SUM(amount_cents) FROM orders GROUP BY status ORDER BY status";
        let explain = physical_plan_text(&explain_plan_rows(&ctx, grouped_sql).await);
        assert!(explain.contains("KvAggregateExec:"), "{explain}");

        state.range_calls.store(0, AtomicOrdering::SeqCst);
        state.range_reduce_calls.store(0, AtomicOrdering::SeqCst);

        let batches = ctx
            .sql(grouped_sql)
            .await
            .expect("query")
            .collect()
            .await
            .expect("collect");

        assert_eq!(batches.iter().map(|b| b.num_rows()).sum::<usize>(), 2);
        let batch = &batches[0];
        assert_eq!(
            ScalarValue::try_from_array(batch.column(0), 0).expect("status scalar"),
            ScalarValue::Utf8(Some("closed".to_string()))
        );
        assert_eq!(
            ScalarValue::try_from_array(batch.column(1), 0).expect("sum scalar"),
            ScalarValue::Int64(Some(15))
        );
        assert_eq!(
            ScalarValue::try_from_array(batch.column(0), 1).expect("status scalar"),
            ScalarValue::Utf8(Some("open".to_string()))
        );
        assert_eq!(
            ScalarValue::try_from_array(batch.column(1), 1).expect("sum scalar"),
            ScalarValue::Int64(Some(40))
        );
        assert_eq!(state.range_calls.load(AtomicOrdering::SeqCst), 0);
        assert!(
            state.range_reduce_calls.load(AtomicOrdering::SeqCst) >= 1,
            "unaliased group-by aggregate should use grouped range reduction path"
        );

        let total_sql = "SELECT SUM(amount_cents) FROM orders";
        let explain = physical_plan_text(&explain_plan_rows(&ctx, total_sql).await);
        assert!(explain.contains("KvAggregateExec:"), "{explain}");

        let batches = ctx
            .sql(total_sql)
            .await
            .expect("query")
            .collect()
            .await
            .expect("collect");

        assert_eq!(batches.iter().map(|b| b.num_rows()).sum::<usize>(), 1);
        assert_eq!(
            ScalarValue::try_from_array(batches[0].column(0), 0).expect("sum scalar"),
            ScalarValue::Int64(Some(55))
        );

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn aggregate_pushdown_group_by_float_canonicalizes_signed_zero() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state.clone()).await;
        let client = StoreClient::new(&base_url);

        let schema = KvSchema::new(client.unprefixed())
            .table(
                "metrics",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("score", DataType::Float64, false),
                ],
                vec!["id".to_string()],
                vec![],
            )
            .expect("schema");

        let mut writer = schema.batch_writer();
        for (id, score) in [(1, -0.0), (2, 0.0), (3, 1.5)] {
            writer
                .insert(
                    "metrics",
                    vec![CellValue::Int64(id), CellValue::Float64(score)],
                )
                .expect("row");
        }
        writer.flush().await.expect("flush");

        let ctx = SqlContext::new(schema.store().clone());
        ctx.register_schema(schema).expect("register");

        state.range_calls.store(0, AtomicOrdering::SeqCst);
        state.range_reduce_calls.store(0, AtomicOrdering::SeqCst);

        let batches = ctx
            .sql(
                "SELECT score, COUNT(*) AS row_count \
                 FROM metrics GROUP BY score ORDER BY row_count DESC, score",
            )
            .await
            .expect("query")
            .collect()
            .await
            .expect("collect");

        assert_eq!(batches.iter().map(|b| b.num_rows()).sum::<usize>(), 2);
        let batch = &batches[0];
        let top_score = batch
            .column(0)
            .as_any()
            .downcast_ref::<Float64Array>()
            .expect("score float64")
            .value(0);
        assert_eq!(top_score.to_bits(), 0.0f64.to_bits());
        assert_count_scalar(batch, 1, 0, 2);
        assert_eq!(state.range_calls.load(AtomicOrdering::SeqCst), 0);
        assert!(
            state.range_reduce_calls.load(AtomicOrdering::SeqCst) >= 1,
            "float group-by aggregate should stay on grouped reduction path"
        );

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn aggregate_pushdown_supports_filtered_group_by_queries() {
        let state = MockState {
            kv: Arc::new(Mutex::new(BTreeMap::new())),
            range_calls: Arc::new(AtomicUsize::new(0)),
            range_reduce_calls: Arc::new(AtomicUsize::new(0)),
            sequence_number: Arc::new(AtomicU64::new(0)),
        };
        let (base_url, shutdown_tx) = spawn_mock_server(state.clone()).await;
        let client = StoreClient::new(&base_url);

        let schema = KvSchema::new(client.unprefixed())
            .table(
                "orders",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("region", DataType::Utf8, false),
                    TableColumnConfig::new("status", DataType::Utf8, false),
                    TableColumnConfig::new("amount_cents", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![IndexSpec::new("status_idx", vec!["status".to_string()])
                    .expect("valid")
                    .with_cover_columns(vec!["region".to_string(), "amount_cents".to_string()])],
            )
            .expect("schema");

        let mut writer = schema.batch_writer();
        for (id, region, status, amount) in [
            (1, "east", "open", 10),
            (2, "east", "closed", 20),
            (3, "west", "open", 30),
            (4, "north", "closed", 40),
        ] {
            writer
                .insert(
                    "orders",
                    vec![
                        CellValue::Int64(id),
                        CellValue::Utf8(region.to_string()),
                        CellValue::Utf8(status.to_string()),
                        CellValue::Int64(amount),
                    ],
                )
                .expect("row");
        }
        writer.flush().await.expect("flush");

        let ctx = SqlContext::new(schema.store().clone());
        ctx.register_schema(schema).expect("register");

        state.range_calls.store(0, AtomicOrdering::SeqCst);
        state.range_reduce_calls.store(0, AtomicOrdering::SeqCst);

        let batches = ctx
            .sql(
                "SELECT region, \
                        COUNT(*) FILTER (WHERE status = 'open') AS open_count, \
                        SUM(amount_cents) FILTER (WHERE status = 'closed') AS closed_total \
                 FROM orders \
                 GROUP BY region \
                 ORDER BY region",
            )
            .await
            .expect("query")
            .collect()
            .await
            .expect("collect");

        assert_eq!(batches.iter().map(|b| b.num_rows()).sum::<usize>(), 3);
        let batch = &batches[0];

        assert_eq!(
            ScalarValue::try_from_array(batch.column(0), 0).expect("region scalar"),
            ScalarValue::Utf8(Some("east".to_string()))
        );
        assert_count_scalar(batch, 1, 0, 1);
        assert_eq!(
            ScalarValue::try_from_array(batch.column(2), 0).expect("sum scalar"),
            ScalarValue::Int64(Some(20))
        );

        assert_eq!(
            ScalarValue::try_from_array(batch.column(0), 1).expect("region scalar"),
            ScalarValue::Utf8(Some("north".to_string()))
        );
        assert_count_scalar(batch, 1, 1, 0);
        assert_eq!(
            ScalarValue::try_from_array(batch.column(2), 1).expect("sum scalar"),
            ScalarValue::Int64(Some(40))
        );

        assert_eq!(
            ScalarValue::try_from_array(batch.column(0), 2).expect("region scalar"),
            ScalarValue::Utf8(Some("west".to_string()))
        );
        assert_count_scalar(batch, 1, 2, 1);
        assert_eq!(
            ScalarValue::try_from_array(batch.column(2), 2).expect("sum scalar"),
            ScalarValue::Int64(None)
        );

        assert_eq!(state.range_calls.load(AtomicOrdering::SeqCst), 0);
        assert_eq!(
            state.range_reduce_calls.load(AtomicOrdering::SeqCst),
            1,
            "aggregate filters should share one grouped reduction"
        );

        let _ = shutdown_tx.send(());
    }

    mod e2e {
        use super::*;
        use exoware_sdk::StoreClient;

        struct TestServers {
            ingest_url: String,
            query_url: String,
        }

        impl TestServers {
            fn client(&self) -> StoreClient {
                StoreClient::builder()
                    .health_url(&self.query_url)
                    .ingest_url(&self.ingest_url)
                    .query_url(&self.query_url)
                    .prune_url(&self.ingest_url)
                    .retention_url(&self.ingest_url)
                    .stream_url(&self.query_url)
                    .build()
                    .expect("test server URLs are set")
            }
        }

        async fn spawn_e2e_servers() -> TestServers {
            let (_task, url) = exoware_simulator::open_temp()
                .await
                .expect("spawn simulator");
            TestServers {
                ingest_url: url.clone(),
                query_url: url,
            }
        }

        #[tokio::test]
        async fn sql_insert_and_select_through_real_ingest_query_workers() {
            let servers = spawn_e2e_servers().await;
            let client = servers.client();

            let schema = KvSchema::new(client.unprefixed())
                .table(
                    "orders",
                    vec![
                        TableColumnConfig::new("id", DataType::Int64, false),
                        TableColumnConfig::new("status", DataType::Utf8, false),
                        TableColumnConfig::new("amount_cents", DataType::Int64, false),
                    ],
                    vec!["id".to_string()],
                    vec![IndexSpec::new("status_idx", vec!["status".to_string()])
                        .expect("valid")
                        .with_cover_columns(vec!["amount_cents".to_string()])],
                )
                .expect("schema");

            let mut writer = schema.batch_writer();
            for (id, status, amount) in [
                (1i64, "open", 100i64),
                (2, "closed", 200),
                (3, "open", 300),
                (4, "closed", 400),
                (5, "open", 500),
            ] {
                writer
                    .insert(
                        "orders",
                        vec![
                            CellValue::Int64(id),
                            CellValue::Utf8(status.to_string()),
                            CellValue::Int64(amount),
                        ],
                    )
                    .expect("insert row");
            }
            writer.flush().await.expect("flush batch");

            let ctx = SqlContext::new(schema.store().clone());
            ctx.register_schema(schema).expect("register tables");

            let batches = ctx
                .sql("SELECT id, amount_cents FROM orders ORDER BY id")
                .await
                .expect("full scan query")
                .collect()
                .await
                .expect("collect full scan");
            let total_rows: usize = batches.iter().map(|b| b.num_rows()).sum();
            assert_eq!(total_rows, 5, "all 5 rows returned from full scan");

            let mut ids = Vec::new();
            let mut amounts = Vec::new();
            for batch in &batches {
                let id_col = batch
                    .column(0)
                    .as_any()
                    .downcast_ref::<Int64Array>()
                    .expect("id column");
                let amt_col = batch
                    .column(1)
                    .as_any()
                    .downcast_ref::<Int64Array>()
                    .expect("amount column");
                for i in 0..batch.num_rows() {
                    ids.push(id_col.value(i));
                    amounts.push(amt_col.value(i));
                }
            }
            assert_eq!(ids, vec![1, 2, 3, 4, 5]);
            assert_eq!(amounts, vec![100, 200, 300, 400, 500]);

            let filtered = ctx
                .sql(
                    "SELECT id, amount_cents FROM orders \
                     WHERE status = 'open' ORDER BY id",
                )
                .await
                .expect("filtered query")
                .collect()
                .await
                .expect("collect filtered");
            let mut filtered_ids = Vec::new();
            let mut filtered_amounts = Vec::new();
            for batch in &filtered {
                let id_col = batch
                    .column(0)
                    .as_any()
                    .downcast_ref::<Int64Array>()
                    .expect("id column");
                let amt_col = batch
                    .column(1)
                    .as_any()
                    .downcast_ref::<Int64Array>()
                    .expect("amount column");
                for i in 0..batch.num_rows() {
                    filtered_ids.push(id_col.value(i));
                    filtered_amounts.push(amt_col.value(i));
                }
            }
            assert_eq!(filtered_ids, vec![1, 3, 5]);
            assert_eq!(filtered_amounts, vec![100, 300, 500]);

            let agg = ctx
                .sql(
                    "SELECT COUNT(*) AS cnt, SUM(amount_cents) AS total \
                     FROM orders WHERE status = 'open'",
                )
                .await
                .expect("aggregate query")
                .collect()
                .await
                .expect("collect aggregate");
            assert_eq!(agg.len(), 1);
            let batch = &agg[0];
            assert_eq!(batch.num_rows(), 1);
            assert_count_scalar(batch, 0, 0, 3);
            let total = ScalarValue::try_from_array(batch.column(1), 0).expect("sum scalar");
            match total {
                ScalarValue::Int64(Some(v)) => assert_eq!(v, 900),
                other => panic!("unexpected sum type: {other:?}"),
            }
        }
    }
}
