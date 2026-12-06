//! Connect-backed server for `sql.v1`.
//!
//! [`SqlServer`] builds a DataFusion session over a [`KvSchema`] and exposes:
//! - [`Service::query`] unary SQL against that session.
//! - [`Service::subscribe`] streaming: for every atomic ingest batch that
//!   touches a registered table's primary-key family, decode its rows
//!   and evaluate the subscriber's SQL `WHERE` predicate against just those
//!   rows. Each matching batch produces one [`SubscribeResponse`] carrying
//!   only the rows that satisfied the predicate.
//!
//! Query results and subscription frames preserve their Arrow schema in IPC streams.
//!
//! Subscription predicates are scalar boolean expressions over the named table.
//! DataFusion compiles each predicate once and filters incoming Arrow batches.
//! Stable functions such as `now()` use the subscription start time. Volatile
//! functions are evaluated for each batch. Subqueries, aggregates, window
//! functions, async functions, and row-expanding expressions are not
//! subscription predicates.

#![allow(refining_impl_trait)]

use crate::{
    builder::ProjectedBatchBuilder,
    codec::decode_primary_key_selected,
    filter::ScanAccessPlan,
    nesting::{plan_statement, verify_predicate_nesting},
    predicate::QueryPredicate,
    proto::sql::v1::{
        Column as ProtoColumn, Index as ProtoIndex, IndexLayout as ProtoIndexLayout, QueryRequest,
        QueryResponse, Service, ServiceServer, SubscribeRequest, SubscribeResponse,
        Table as ProtoTable, TablesRequest, TablesResponse,
    },
    schema::KvSchema,
    types::{IndexLayout, ResolvedIndexSpec, TableModel, MAX_TABLE_NAME_LEN},
    SqlContext,
};
#[cfg(test)]
use bytes::Bytes;
use connectrpc::{ConnectError, ConnectRpcService, RequestContext as Context, ServiceRequest};
use datafusion::{
    arrow::{
        datatypes::{DataType, SchemaRef},
        error::ArrowError,
        ipc::writer::StreamWriter,
        record_batch::RecordBatch,
    },
    common::{
        plan_err,
        tree_node::{TreeNode, TreeNodeRecursion},
        DFSchema, DataFusionError, Result as DataFusionResult, TableReference,
    },
    logical_expr::{
        dml::InsertOp, simplify::SimplifyContext, DdlStatement, DmlStatement, Expr, ExprSchemable,
        LogicalPlan, Statement, WriteOp,
    },
    optimizer::simplify_expressions::ExprSimplifier,
    physical_expr::PhysicalExpr,
    physical_plan::{filter::batch_filter, SendableRecordBatchStream},
    prelude::SessionContext as DataFusionContext,
};
use exoware_sdk::{
    kv_codec::{decode_stored_row, Utf8},
    limits::PutTooLarge,
    proto::{
        google::rpc::{bad_request::FieldViolation, BadRequest, ErrorInfo},
        with_bad_request_detail, with_error_info_detail,
    },
    selector::Selector,
    stream_filter::StreamFilter,
    PrefixedStoreClient, ReadSession, StoreBatch, StoreBatchEntry, StreamSubscription,
};
use futures::{
    stream::{self, Stream},
    FutureExt, TryStreamExt,
};
#[cfg(test)]
use std::collections::HashMap;
use std::{future::Future, panic::AssertUnwindSafe, pin::Pin, sync::Arc};

/// Size limit for Connect request bodies and messages on the SQL service.
const MAX_CONNECTRPC_BODY_BYTES: usize = 256 * 1024 * 1024;

type SubscribeStream = Pin<Box<dyn Stream<Item = Result<SubscribeResponse, ConnectError>> + Send>>;

/// Table metadata and column access for decoding subscription batches.
#[derive(Clone)]
struct TableStream {
    /// Table layout used to decode base rows.
    model: Arc<TableModel>,
    /// Decode plan that projects every column with no predicate.
    access_plan: Arc<ScanAccessPlan>,
    /// Subscription selector matching every key under the table's primary-key prefix, so
    /// secondary index entries are excluded.
    selector: Selector,
    /// Secondary index specs reported by the `Tables` RPC.
    indexes: Arc<Vec<ResolvedIndexSpec>>,
}

impl TableStream {
    fn new(model: Arc<TableModel>, indexes: Arc<Vec<ResolvedIndexSpec>>) -> Self {
        let projection: Option<Vec<usize>> = Some((0..model.columns.len()).collect());
        let access_plan = Arc::new(ScanAccessPlan::new(
            &model,
            &projection,
            &QueryPredicate::default(),
        ));
        let selector = Selector {
            prefix: model.primary_key_prefix.as_bytes().clone(),
            payload_regex: Utf8::from("(?s-u).*"),
        };
        Self {
            access_plan,
            model,
            selector,
            indexes,
        }
    }

    fn decode_batch(&self, entries: &[StoreBatchEntry]) -> DataFusionResult<RecordBatch> {
        let mut builder = ProjectedBatchBuilder::from_access_plan(&self.model, &self.access_plan);
        for StoreBatchEntry { key, value } in entries {
            if !self.model.primary_key_prefix.matches(key) {
                continue;
            }
            let Some(pk_values) = decode_primary_key_selected(
                self.model.table_prefix,
                key,
                &self.model,
                &self.access_plan.required_pk_mask,
            ) else {
                continue;
            };
            let Ok(archived) = decode_stored_row(value) else {
                continue;
            };
            if archived.values.len() != self.model.columns.len() {
                continue;
            }
            let _ = builder.append_archived_row(&pk_values, &archived)?;
        }
        builder.finish(&self.model.schema)
    }
}

/// SQL server bound to a single [`KvSchema`].
///
/// Construct with [`SqlServer::new`], pass to [`sql_stack`] to mount
/// on an axum router.
pub struct SqlServer {
    /// Catalog, settings, functions, and prepared statements that every request starts from.
    /// `Query` runs each statement on a copy with its own read session and rejects the
    /// statements that would change this context, so only the embedder configures it.
    ctx: Arc<SqlContext>,
    /// Unique table names and subscription state in schema declaration order. A linear lookup
    /// suffices because a schema holds at most `MAX_TABLES` tables.
    streams: Vec<(String, TableStream)>,
    /// Store client for subscriptions and per-query read sessions.
    store: PrefixedStoreClient,
}

impl SqlServer {
    /// Build a server from a [`KvSchema`]. The schema's tables are registered
    /// in a new [`SqlContext`] that drives both unary `Query` and the
    /// scalar predicate compilation on `Subscribe`.
    pub fn new(schema: KvSchema) -> DataFusionResult<Self> {
        let store = schema.store().clone();
        let streams = schema
            .tables()
            .iter()
            .map(|(name, table)| {
                (
                    name.clone(),
                    TableStream::new(table.model.clone(), table.index_specs.clone()),
                )
            })
            .collect();
        let ctx = SqlContext::new(store.clone());
        ctx.register_schema(schema)?;
        Ok(Self {
            ctx: Arc::new(ctx),
            streams,
            store,
        })
    }

    /// Borrow the SQL context for direct queries and table registration.
    pub fn context(&self) -> &SqlContext {
        &self.ctx
    }

    fn stream(&self, table: &str) -> Result<&TableStream, ConnectError> {
        self.streams
            .iter()
            .find(|(name, _)| name == table)
            .map(|(_, stream)| stream)
            .ok_or_else(|| ConnectError::not_found(format!("unknown table '{table}'")))
    }

    fn describe_tables(&self) -> Vec<ProtoTable> {
        self.streams
            .iter()
            .map(|(name, stream)| {
                let columns = stream
                    .model
                    .schema
                    .fields()
                    .iter()
                    .map(|field| ProtoColumn {
                        name: field.name().clone(),
                        data_type: format!("{}", field.data_type()),
                        nullable: field.is_nullable(),
                        ..Default::default()
                    })
                    .collect();
                let primary_key_columns = stream
                    .model
                    .primary_key_indices
                    .iter()
                    .map(|&idx| idx as u32)
                    .collect();
                let indexes = stream
                    .indexes
                    .iter()
                    .map(|spec| {
                        let key_set: std::collections::HashSet<usize> =
                            spec.key_columns.iter().copied().collect();
                        ProtoIndex {
                            name: spec.name.clone(),
                            layout: proto_index_layout(spec.layout).into(),
                            key_columns: spec.key_columns.iter().map(|&idx| idx as u32).collect(),
                            // Columns stored in the index payload beyond the
                            // key itself ("covered" columns that let point
                            // lookups skip the base-row fetch).
                            cover_columns: spec
                                .value_column_mask
                                .iter()
                                .enumerate()
                                .filter_map(|(idx, covered)| {
                                    (*covered && !key_set.contains(&idx)).then_some(idx as u32)
                                })
                                .collect(),
                            ..Default::default()
                        }
                    })
                    .collect();
                ProtoTable {
                    name: name.clone(),
                    columns,
                    primary_key_columns,
                    indexes,
                    ..Default::default()
                }
            })
            .collect()
    }
}

const fn proto_index_layout(layout: IndexLayout) -> ProtoIndexLayout {
    match layout {
        IndexLayout::Lexicographic => ProtoIndexLayout::INDEX_LAYOUT_LEXICOGRAPHIC,
        IndexLayout::ZOrder => ProtoIndexLayout::INDEX_LAYOUT_Z_ORDER,
    }
}

/// Turn a [`SqlServer`] into a mounted Connect service stack ready to hand to
/// axum's `fallback_service`.
pub fn sql_stack(server: Arc<SqlServer>) -> ConnectRpcService<ServiceServer<SqlConnect>> {
    ConnectRpcService::new(ServiceServer::new(SqlConnect::new(server)))
        .with_limits(
            connectrpc::Limits::default()
                .with_max_request_body_size(MAX_CONNECTRPC_BODY_BYTES)
                .with_max_message_size(MAX_CONNECTRPC_BODY_BYTES),
        )
        .with_compression(exoware_sdk::connect_compression_registry())
}

/// Connect handler implementing `sql.v1.Service`.
#[derive(Clone)]
pub struct SqlConnect {
    /// Server state shared by every RPC.
    server: Arc<SqlServer>,
}

impl SqlConnect {
    pub const fn new(server: Arc<SqlServer>) -> Self {
        Self { server }
    }
}

impl Service for SqlConnect {
    fn subscribe(
        &self,
        _ctx: Context,
        request: ServiceRequest<'_, SubscribeRequest>,
    ) -> impl Future<Output = connectrpc::ServiceResult<SubscribeStream>> + Send {
        let server = self.server.clone();
        async move {
            // Enforce the buf.validate lengths declared in stream.proto.
            validate_field_length("table", request.table, 1, MAX_TABLE_NAME_LEN)?;
            validate_field_length("where_sql", request.where_sql, 0, 4096)?;

            let table_name = request.table.to_string();
            let where_sql = request.where_sql.trim().to_string();
            let since = request.since_sequence_number.filter(|seq| *seq != 0);
            let stream = server.stream(&table_name)?.clone();
            let predicate = compile_subscription_predicate(
                server.ctx.datafusion(),
                &stream.model.schema,
                &table_name,
                &where_sql,
            )
            .map_err(datafusion_error_to_connect)?;

            let filter = StreamFilter {
                selectors: vec![stream.selector.clone()],
                value_filters: vec![],
            };
            let sub = server
                .store
                .stream()
                .subscribe(filter, since)
                .await
                .map_err(|err| client_error_to_connect(&err))?;

            let output = Box::pin(BatchPredicateStream::new(sub, stream, predicate));
            Ok(connectrpc::Response::stream(output as SubscribeStream))
        }
    }

    fn tables(
        &self,
        _ctx: Context,
        _request: ServiceRequest<'_, TablesRequest>,
    ) -> impl Future<Output = connectrpc::ServiceResult<TablesResponse>> + Send {
        let server = self.server.clone();
        async move {
            connectrpc::Response::ok(TablesResponse {
                tables: server.describe_tables(),
                ..Default::default()
            })
        }
    }

    fn query(
        &self,
        _ctx: Context,
        request: ServiceRequest<'_, QueryRequest>,
    ) -> impl Future<Output = connectrpc::ServiceResult<QueryResponse>> + Send {
        let server = self.server.clone();
        AssertUnwindSafe(async move {
            // Enforce the buf.validate length declared in query.proto.
            validate_field_length("sql", request.sql, 1, 65_535)?;

            let sql = request.sql.to_string();
            let min_sequence_number = request.min_sequence_number;
            let read_session = ReadSession::monotonic(server.store.clone(), min_sequence_number);
            let ctx = server.ctx.with_read_session(read_session.clone());

            // A statement is measured while it is parsed and planned, because everything after
            // that recurses along its nesting.
            let state = ctx.datafusion().state();
            let plan = plan_statement(&state, &sql)
                .await
                .map_err(datafusion_error_to_connect)?;
            verify_remote_plan(&plan).map_err(datafusion_error_to_connect)?;

            // The frame holds the plan that runs. For an EXECUTE that is the statement the
            // embedder prepared, which is held to the same rules as a statement sent directly.
            // An EXECUTE that names no prepared statement or passes the wrong parameters fails
            // here, before anything runs, and that is the caller's error.
            let execute = matches!(plan, LogicalPlan::Statement(Statement::Execute(_)));
            let df = ctx
                .datafusion()
                .execute_logical_plan(plan)
                .await
                .map_err(|error| {
                    if execute {
                        execute_error_to_connect(error)
                    } else {
                        datafusion_error_to_connect(error)
                    }
                })?;
            verify_remote_plan(df.logical_plan()).map_err(datafusion_error_to_connect)?;
            let batches = df
                .execute_stream()
                .await
                .map_err(datafusion_error_to_connect)?;
            let results = encode_query_results(batches, MAX_CONNECTRPC_BODY_BYTES)
                .await?
                .into();

            let sequence_number = read_session.evaluated_sequence();
            connectrpc::Response::ok(QueryResponse {
                results,
                sequence_number,
                ..Default::default()
            })
        })
        .catch_unwind()
        .map(|result| {
            result.unwrap_or_else(|_| Err(ConnectError::internal("SQL query execution panicked")))
        })
    }
}

/// Encodes query results as one Arrow IPC stream. Encoding fails with `resource_exhausted`
/// as soon as the stream exceeds `limit` bytes. That early return drops the batch stream and
/// so cancels the rest of the query.
async fn encode_query_results(
    mut batches: SendableRecordBatchStream,
    limit: usize,
) -> Result<Vec<u8>, ConnectError> {
    let exceeded = || {
        ConnectError::resource_exhausted(format!(
            "query results exceed the {limit}-byte response limit"
        ))
    };
    let mut writer = StreamWriter::try_new(Vec::new(), &batches.schema())
        .map_err(|error| datafusion_error_to_connect(error.into()))?;
    while let Some(batch) = batches
        .try_next()
        .await
        .map_err(datafusion_error_to_connect)?
    {
        writer
            .write(&batch)
            .map_err(|error| datafusion_error_to_connect(error.into()))?;
        if writer.get_ref().len() > limit {
            return Err(exceeded());
        }
    }
    let results = writer
        .into_inner()
        .map_err(|error| datafusion_error_to_connect(error.into()))?;
    if results.len() > limit {
        return Err(exceeded());
    }
    Ok(results)
}

type BatchEvaluator =
    Box<dyn FnMut(StoreBatch) -> Result<Option<SubscribeResponse>, ConnectError> + Send>;
type SubscriptionStream = Pin<Box<dyn Stream<Item = Result<StoreBatch, ConnectError>> + Send>>;
type SubscriptionEvent = Option<Result<StoreBatch, ConnectError>>;

/// Store batches a single poll may evaluate without producing a response before it yields.
const MAX_FILTERED_FRAMES_PER_POLL: usize = 16;

/// Subscription stream that yields one response for each Store batch with matching rows.
///
/// Batches without matching rows produce nothing. The stream ends after the first error.
struct BatchPredicateStream {
    /// Store batches from the subscription.
    upstream: SubscriptionStream,
    /// Decodes and filters one batch, returning `None` when no rows match.
    evaluator: BatchEvaluator,
    /// Event saved by the look-ahead poll that registers demand before evaluating the current
    /// batch. `Some(None)` records the end of the upstream.
    staged: Option<SubscriptionEvent>,
    /// Set once the stream has ended or yielded an error. Later polls return `None`.
    done: bool,
}

impl BatchPredicateStream {
    fn new(
        sub: StreamSubscription,
        state: TableStream,
        predicate: Option<Arc<dyn PhysicalExpr>>,
    ) -> Self {
        let upstream = subscription_stream(sub);
        let evaluator = move |frame| evaluate_batch(&state, predicate.as_ref(), frame);
        Self::with_evaluator(upstream, evaluator)
    }

    fn with_evaluator<S, E>(upstream: S, evaluator: E) -> Self
    where
        S: Stream<Item = Result<StoreBatch, ConnectError>> + Send + 'static,
        E: FnMut(StoreBatch) -> Result<Option<SubscribeResponse>, ConnectError> + Send + 'static,
    {
        Self {
            upstream: Box::pin(upstream),
            evaluator: Box::new(evaluator),
            staged: None,
            done: false,
        }
    }
}

fn subscription_stream(sub: StreamSubscription) -> SubscriptionStream {
    Box::pin(stream::unfold(Some(sub), |sub| async move {
        let mut sub = sub?;
        match sub.next().await {
            Ok(Some(frame)) => Some((Ok(frame), Some(sub))),
            Ok(None) => None,
            Err(err) => Some((Err(client_error_to_connect(&err)), None)),
        }
    }))
}

impl Stream for BatchPredicateStream {
    type Item = Result<SubscribeResponse, ConnectError>;

    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if this.done {
            return std::task::Poll::Ready(None);
        }

        for _ in 0..MAX_FILTERED_FRAMES_PER_POLL {
            let event = match this.staged.take() {
                Some(event) => event,
                None => match this.upstream.as_mut().poll_next(cx) {
                    std::task::Poll::Pending => return std::task::Poll::Pending,
                    std::task::Poll::Ready(event) => event,
                },
            };

            let frame = match event {
                Some(Ok(frame)) => frame,
                Some(Err(err)) => {
                    this.done = true;
                    return std::task::Poll::Ready(Some(Err(err)));
                }
                None => {
                    this.done = true;
                    return std::task::Poll::Ready(None);
                }
            };
            // Register demand for one later frame before evaluating this batch
            if let std::task::Poll::Ready(event) = this.upstream.as_mut().poll_next(cx) {
                this.staged = Some(event);
            }
            match (this.evaluator)(frame) {
                Ok(Some(response)) => return std::task::Poll::Ready(Some(Ok(response))),
                Ok(None) => {}
                Err(err) => {
                    this.staged = None;
                    this.done = true;
                    return std::task::Poll::Ready(Some(Err(err)));
                }
            }
        }
        // Yield after a run of rejected frames so cancellation and other tasks can progress
        cx.waker().wake_by_ref();
        std::task::Poll::Pending
    }
}

fn evaluate_batch(
    state: &TableStream,
    predicate: Option<&Arc<dyn PhysicalExpr>>,
    frame: StoreBatch,
) -> Result<Option<SubscribeResponse>, ConnectError> {
    let batch = state
        .decode_batch(&frame.entries)
        .map_err(datafusion_error_to_connect)?;
    if batch.num_rows() == 0 {
        return Ok(None);
    }

    let filtered = match predicate {
        Some(predicate) => batch_filter(&batch, predicate).map_err(datafusion_error_to_connect)?,
        None => batch,
    };
    if filtered.num_rows() == 0 {
        return Ok(None);
    }

    let mut writer = StreamWriter::try_new(Vec::new(), &filtered.schema())
        .map_err(|error| datafusion_error_to_connect(error.into()))?;
    writer
        .write(&filtered)
        .map_err(|error| datafusion_error_to_connect(error.into()))?;
    let results = writer
        .into_inner()
        .map_err(|error| datafusion_error_to_connect(error.into()))?
        .into();
    Ok(Some(SubscribeResponse {
        sequence_number: frame.sequence_number,
        results,
        ..Default::default()
    }))
}

/// Rejects remote statements that would read or write the server's files, change state that
/// every caller shares, or write other than with `INSERT INTO`. Like DataFusion's
/// `SQLOptions::verify_plan`, the check visits every node, including subqueries and the
/// inputs of `EXPLAIN` and `PREPARE`.
///
/// The shared state is the catalog, the runtime environment, the settings, the functions,
/// and the prepared statements. A caller has no session of its own, so a change to any of
/// them would reach every other caller's statements. Embedders change them on the server's
/// [`SqlContext`], and `EXECUTE` runs the statements they prepare there.
///
/// Both matches name every kind of plan and statement, so a kind that a DataFusion upgrade
/// adds does not compile until it is classified here.
fn verify_remote_plan(plan: &LogicalPlan) -> DataFusionResult<()> {
    plan.apply_with_subqueries(|node| {
        let what = match node {
            LogicalPlan::Copy(_) => "COPY",
            LogicalPlan::Ddl(DdlStatement::CreateExternalTable(_)) => "CREATE EXTERNAL TABLE",
            LogicalPlan::Ddl(DdlStatement::CreateFunction(_)) => "CREATE FUNCTION",
            LogicalPlan::Ddl(DdlStatement::DropFunction(_)) => "DROP FUNCTION",
            LogicalPlan::Ddl(_) => "changing the catalog",
            LogicalPlan::Dml(DmlStatement {
                op: WriteOp::Insert(InsertOp::Append),
                ..
            }) => return Ok(TreeNodeRecursion::Continue),
            LogicalPlan::Dml(_) => "a write other than INSERT INTO",
            LogicalPlan::Statement(statement) => match statement {
                Statement::SetVariable(_) => "SET",
                Statement::ResetVariable(_) => "RESET",
                Statement::Prepare(_) => "PREPARE",
                Statement::Deallocate(_) => "DEALLOCATE",
                Statement::TransactionStart(_) => "starting a transaction",
                Statement::TransactionEnd(_) => "ending a transaction",
                // DataFusion runs the prepared statement only of an EXECUTE that is the whole
                // plan, and the caller checks the statement that one runs.
                Statement::Execute(_) if std::ptr::eq(node, plan) => {
                    return Ok(TreeNodeRecursion::Continue)
                }
                Statement::Execute(_) => "EXECUTE inside another statement",
            },
            LogicalPlan::Projection(_)
            | LogicalPlan::Filter(_)
            | LogicalPlan::Window(_)
            | LogicalPlan::Aggregate(_)
            | LogicalPlan::Sort(_)
            | LogicalPlan::Join(_)
            | LogicalPlan::Repartition(_)
            | LogicalPlan::Union(_)
            | LogicalPlan::TableScan(_)
            | LogicalPlan::EmptyRelation(_)
            | LogicalPlan::Subquery(_)
            | LogicalPlan::SubqueryAlias(_)
            | LogicalPlan::Limit(_)
            | LogicalPlan::Values(_)
            | LogicalPlan::Explain(_)
            | LogicalPlan::Analyze(_)
            | LogicalPlan::Extension(_)
            | LogicalPlan::Distinct(_)
            | LogicalPlan::DescribeTable(_)
            | LogicalPlan::Unnest(_)
            | LogicalPlan::RecursiveQuery(_) => return Ok(TreeNodeRecursion::Continue),
        };
        plan_err!("{what} is not supported by the SQL service")
    })
    .map(|_| ())
}

fn compile_subscription_predicate(
    ctx: &DataFusionContext,
    schema: &SchemaRef,
    table_name: &str,
    where_sql: &str,
) -> DataFusionResult<Option<Arc<dyn PhysicalExpr>>> {
    if where_sql.trim().is_empty() {
        return Ok(None);
    }
    let state = ctx.state();
    verify_predicate_nesting(&state, where_sql)?;
    let df_schema = DFSchema::try_from_qualified_schema(TableReference::bare(table_name), schema)?;
    let expression = ctx.parse_sql_expr(where_sql, &df_schema)?;
    expression.apply(|expr| {
        let reason = match expr {
            Expr::AggregateFunction(_)
            | Expr::WindowFunction(_)
            | Expr::Exists(_)
            | Expr::InSubquery(_)
            | Expr::SetComparison(_)
            | Expr::ScalarSubquery(_)
            | Expr::GroupingSet(_)
            | Expr::Placeholder(_)
            | Expr::OuterReferenceColumn(_, _)
            | Expr::Unnest(_) => "must be a scalar boolean expression over the named table",
            // The predicate runs synchronously on each batch.
            Expr::ScalarFunction(function) if function.func.as_async().is_some() => {
                "cannot call an async function"
            }
            _ => return Ok(TreeNodeRecursion::Continue),
        };
        Err(DataFusionError::Plan(format!(
            "subscription predicate {reason}"
        )))
    })?;
    let context = SimplifyContext::builder()
        .with_schema(Arc::new(df_schema.clone()))
        .with_config_options(state.config_options().clone())
        .with_query_execution_start_time(state.execution_props().query_execution_start_time)
        .build();
    let simplifier = ExprSimplifier::new(context);
    let expression = simplifier.coerce(expression, &df_schema)?;
    let expression = match expression.get_type(&df_schema)? {
        DataType::Boolean => expression,
        DataType::Null => expression.cast_to(&DataType::Boolean, &df_schema)?,
        data_type => {
            return Err(DataFusionError::Plan(format!(
                "subscription predicate must return Boolean, got {data_type}"
            )))
        }
    };
    state
        .create_physical_expr(simplifier.simplify(expression)?, &df_schema)
        .map(Some)
}

fn datafusion_error_to_connect(err: DataFusionError) -> ConnectError {
    // DataFusion wraps planner errors in Diagnostic and Context layers, so classify the root cause.
    // Arithmetic and conversion failures come from the values a statement computes, so they are the
    // caller's errors. An INSERT with more entries than one Store write accepts is also the
    // caller's error, and the Store reports such a Put the same way.
    match err.find_root() {
        DataFusionError::Plan(msg)
        | DataFusionError::Configuration(msg)
        | DataFusionError::NotImplemented(msg) => ConnectError::invalid_argument(msg.clone()),
        DataFusionError::SQL(parser_error, _) => {
            ConnectError::invalid_argument(parser_error.to_string())
        }
        DataFusionError::SchemaError(schema_error, _) => {
            ConnectError::invalid_argument(schema_error.to_string())
        }
        DataFusionError::ArrowError(arrow_error, _)
            if matches!(
                **arrow_error,
                ArrowError::DivideByZero
                    | ArrowError::ArithmeticOverflow(_)
                    | ArrowError::CastError(_)
                    | ArrowError::ParseError(_)
            ) =>
        {
            ConnectError::invalid_argument(arrow_error.to_string())
        }
        DataFusionError::ResourcesExhausted(msg) => ConnectError::resource_exhausted(msg.clone()),
        DataFusionError::External(external) => {
            if let Some(client_error) = external.downcast_ref::<exoware_sdk::ClientError>() {
                client_error_to_connect(client_error)
            } else if let Some(too_large) = external.downcast_ref::<PutTooLarge>() {
                ConnectError::invalid_argument(too_large.to_string())
            } else {
                ConnectError::internal(err.to_string())
            }
        }
        _ => ConnectError::internal(err.to_string()),
    }
}

fn client_error_to_connect(err: &exoware_sdk::ClientError) -> ConnectError {
    if let Some(rpc) = err.rpc_error() {
        rpc.clone()
    } else {
        ConnectError::internal(err.to_string())
    }
}

/// Maps an error raised while an `EXECUTE` is resolved to the statement it names, before that
/// statement runs.
///
/// Such an error comes from the caller's request, for example an unknown name or the wrong
/// number of parameters, so it is `invalid_argument` where the general mapping says `internal`.
/// A failed Store call keeps its own code, and a DataFusion internal error marks a bug and
/// stays `internal`.
fn execute_error_to_connect(err: DataFusionError) -> ConnectError {
    let keeps_code = match err.find_root() {
        DataFusionError::Internal(_) => true,
        DataFusionError::External(external) => external.is::<exoware_sdk::ClientError>(),
        _ => false,
    };
    let error = datafusion_error_to_connect(err);
    if keeps_code || error.code != connectrpc::ErrorCode::Internal {
        return error;
    }
    ConnectError::invalid_argument(error.message.unwrap_or_default())
}

/// Rejects a string field whose length, in Unicode code points as buf.validate counts it, is
/// outside `min_len..=max_len`. The error carries `BadRequest` and `ErrorInfo` details shaped
/// like the Store's request validation errors.
fn validate_field_length(
    field: &str,
    value: &str,
    min_len: usize,
    max_len: usize,
) -> Result<(), ConnectError> {
    let len = value.chars().count();
    if (min_len..=max_len).contains(&len) {
        return Ok(());
    }
    let description = format!("{field} must have {min_len} to {max_len} characters, got {len}");
    let error = with_bad_request_detail(
        ConnectError::invalid_argument(format!("{field} length is outside SQL service limits")),
        BadRequest {
            field_violations: vec![FieldViolation {
                field: field.to_string(),
                description: description.clone(),
                ..Default::default()
            }],
            ..Default::default()
        },
    );
    Err(with_error_info_detail(
        error,
        ErrorInfo {
            reason: "INVALID_FIELD_LENGTH".to_string(),
            domain: "sql".to_string(),
            metadata: [
                ("min_len".to_string(), min_len.to_string()),
                ("max_len".to_string(), max_len.to_string()),
                ("description".to_string(), description),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{types::KvTable, TableColumnConfig};
    use axum::serve::{Listener, ListenerExt};
    use buffa::Message;
    use datafusion::{
        arrow::{
            array::{
                Array, ArrayRef, BinaryViewArray, Date32Array, Date64Array, Decimal256Array,
                FixedSizeBinaryBuilder, Int64Array, LargeListArray, StringArray, StringViewArray,
            },
            compute::concat_batches,
            datatypes::{i256, Int64Type, Schema, TimeUnit},
            ipc::reader::StreamReader,
            record_batch::RecordBatchOptions,
        },
        datasource::{source_as_provider, MemTable},
        logical_expr::{create_udf, ColumnarValue, Volatility},
        physical_plan::stream::RecordBatchStreamAdapter,
    };
    use exoware_sdk::{transport::set_tcp_nodelay, StoreClient};
    use futures::{FutureExt, StreamExt};
    use std::{
        collections::VecDeque,
        sync::{
            atomic::{AtomicUsize, Ordering},
            Mutex,
        },
    };

    #[test]
    fn table_metadata_and_subscription_lookup_preserve_schema_order() {
        // Tables are declared out of name order, each with a column named after the table, so
        // a lookup that returns the wrong table is detectable.
        let mut schema = KvSchema::new(StoreClient::new("http://127.0.0.1:1").unprefixed());
        let names = ["zeta", "alpha", "middle"];
        for name in names {
            schema = schema
                .table(
                    name,
                    vec![TableColumnConfig::new(name, DataType::Int64, false)],
                    vec![name.into()],
                    vec![],
                )
                .unwrap();
        }

        // The `Tables` RPC lists tables in declaration order.
        let server = SqlServer::new(schema).unwrap();
        let tables = server.describe_tables();
        assert_eq!(
            tables
                .iter()
                .map(|table| table.name.as_str())
                .collect::<Vec<_>>(),
            names
        );

        // Each declared name resolves to its own table's metadata and subscription state, and
        // an undeclared name does not resolve.
        for (table, name) in tables.iter().zip(names) {
            assert_eq!(table.columns[0].name, name);
            assert_eq!(table.primary_key_columns, [0]);
            assert_eq!(server.stream(name).unwrap().model.columns[0].name, name);
        }
        assert!(server.stream("unknown").is_err());
    }

    #[tokio::test]
    async fn declared_table_names_are_exact_on_every_surface() {
        // Parsed as SQL, `Orders` would fold to `orders`, the dotted names would split into a
        // schema and a table, and the last name would lose its quotes.
        let names = [
            "orders",
            "Orders",
            "Order Events",
            "a.b",
            "public.Orders",
            "\"Orders\"",
        ];
        let mut schema = KvSchema::new(StoreClient::new("http://127.0.0.1:1").unprefixed());
        for name in names {
            schema = schema
                .table(
                    name,
                    vec![TableColumnConfig::new("id", DataType::Int64, false)],
                    vec!["id".into()],
                    vec![],
                )
                .unwrap();
        }
        let server = SqlServer::new(schema).unwrap();

        // The prefix of the table a query scans tells which declared table its name reached.
        let scanned_prefix = async |sql: String| {
            let state = server.context().datafusion().state();
            let plan = state.create_logical_plan(&sql).await.unwrap();
            let mut prefix = None;
            plan.apply(|node| {
                if let LogicalPlan::TableScan(scan) = node {
                    let provider = source_as_provider(&scan.source)?;
                    let table = provider.downcast_ref::<KvTable>().unwrap();
                    prefix = Some(table.model.table_prefix);
                }
                Ok(TreeNodeRecursion::Continue)
            })
            .unwrap();
            prefix.unwrap()
        };

        // `Tables` lists the declared names.
        let listed: Vec<_> = server
            .describe_tables()
            .into_iter()
            .map(|table| table.name)
            .collect();
        assert_eq!(listed, names);

        for (position, name) in names.into_iter().enumerate() {
            let prefix = position as u8;

            // `Subscribe` finds the table by its declared name, and a predicate qualifies
            // columns with that name as a quoted identifier.
            let stream = server.stream(name).unwrap();
            assert_eq!(stream.model.table_prefix, prefix, "{name}");
            let quoted = format!("\"{}\"", name.replace('"', "\"\""));
            compile_subscription_predicate(
                server.context().datafusion(),
                &stream.model.schema,
                name,
                &format!("{quoted}.id = 1"),
            )
            .unwrap_or_else(|error| panic!("the qualifier {quoted} must resolve: {error}"));

            // A query reaches the same table through the same quoted identifier.
            let sql = format!("SELECT id FROM {quoted} WHERE {quoted}.id = 1");
            assert_eq!(scanned_prefix(sql).await, prefix, "{name}");
        }

        // SQL folds an unquoted identifier to lower case, so it names another table.
        assert_eq!(scanned_prefix("SELECT id FROM Orders".into()).await, 0);
    }

    #[test]
    fn table_metadata_reports_arrow_display_data_types() {
        let schema = KvSchema::new(StoreClient::new("http://127.0.0.1:1").unprefixed())
            .table(
                "events",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new(
                        "at",
                        DataType::Timestamp(TimeUnit::Microsecond, None),
                        false,
                    ),
                    TableColumnConfig::new(
                        "at_utc",
                        DataType::Timestamp(TimeUnit::Microsecond, Some("UTC".into())),
                        false,
                    ),
                    TableColumnConfig::new("tags", DataType::new_list(DataType::Int64, true), true),
                ],
                vec!["id".into()],
                vec![],
            )
            .unwrap();
        let server = SqlServer::new(schema).unwrap();
        let tables = server.describe_tables();
        let data_types = tables[0]
            .columns
            .iter()
            .map(|column| column.data_type.as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            data_types,
            [
                "Int64",
                "Timestamp(µs)",
                "Timestamp(µs, \"UTC\")",
                "List(Int64)"
            ]
        );
    }

    #[derive(Clone)]
    struct ObservedRangeTransport {
        requests: Arc<AtomicUsize>,
        sequence_number: u64,
    }

    impl connectrpc::client::ClientTransport for ObservedRangeTransport {
        type ResponseBody = axum::body::Body;
        type Error = ConnectError;

        fn send(
            &self,
            request: axum::http::Request<connectrpc::client::ClientBody>,
        ) -> connectrpc::client::BoxFuture<
            'static,
            Result<axum::http::Response<Self::ResponseBody>, Self::Error>,
        > {
            let transport = self.clone();
            Box::pin(async move {
                assert_eq!(request.uri().path(), "/store.query.v1.Service/Range");
                transport.requests.fetch_add(1, Ordering::SeqCst);
                let response = exoware_sdk::query::RangeFrame {
                    detail: Some(exoware_sdk::query::Detail {
                        sequence_number: transport.sequence_number,
                        ..Default::default()
                    })
                    .into(),
                    ..Default::default()
                };
                let mut body = connectrpc::envelope::Envelope::data(response.encode_to_bytes())
                    .encode()
                    .to_vec();
                body.extend_from_slice(
                    &connectrpc::envelope::Envelope::end_stream(Bytes::from_static(b"{}")).encode(),
                );
                Ok(axum::http::Response::builder()
                    .header("content-type", "application/connect+proto")
                    .body(axum::body::Body::from(body))
                    .unwrap())
            })
        }
    }

    fn check_ipc_fixture(name: &str, ipc: &[u8]) {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../ts/tests/fixtures")
            .join(name);
        if std::env::var_os("UPDATE_SQL_IPC_FIXTURES").is_some() {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, ipc).unwrap();
        }
        assert_eq!(std::fs::read(&path).unwrap(), ipc, "{}", path.display());
    }

    fn ipc_layout_batch() -> RecordBatch {
        let mut zero = FixedSizeBinaryBuilder::new(0);
        zero.append_value([]).unwrap();
        zero.append_null();
        zero.append_value([]).unwrap();
        let mut wide = FixedSizeBinaryBuilder::new(300);
        wide.append_value([7; 300]).unwrap();
        wide.append_null();
        wide.append_value([9; 300]).unwrap();
        let arrays: Vec<(&str, ArrayRef)> = vec![
            (
                "dates",
                Arc::new(Date64Array::from(vec![
                    Some(9_223_372_036_828_800_000),
                    None,
                    Some(-9_223_372_036_828_800_000),
                ])),
            ),
            ("binary0", Arc::new(zero.finish())),
            ("binary300", Arc::new(wide.finish())),
            (
                "text_view",
                Arc::new(StringViewArray::from(vec![
                    Some("short"),
                    Some("this value lives outside the inline view"),
                    None,
                ])),
            ),
            (
                "binary_view",
                Arc::new(BinaryViewArray::from_iter([
                    Some(b"abc".as_slice()),
                    Some(b"this binary value also exceeds twelve bytes".as_slice()),
                    None,
                ])),
            ),
            (
                "large_list",
                Arc::new(LargeListArray::from_iter_primitive::<Int64Type, _, _>([
                    Some(vec![Some(1), None]),
                    None,
                    Some(vec![]),
                ])),
            ),
            (
                "decimal256",
                Arc::new(
                    Decimal256Array::from(vec![
                        Some(i256::from_i128(-12345)),
                        None,
                        Some(i256::from_i128(9007199254740993)),
                    ])
                    .with_precision_and_scale(50, 2)
                    .unwrap(),
                ),
            ),
            ("all_null", Arc::new(Date32Array::from(vec![None; 3]))),
        ];
        let batch = RecordBatch::try_from_iter(arrays).unwrap();
        let schema = Schema::new_with_metadata(
            batch.schema().fields().clone(),
            HashMap::from([("source".to_string(), "native IPC fixture".to_string())]),
        );
        batch.with_schema(Arc::new(schema)).unwrap()
    }

    #[tokio::test]
    async fn query_response_reports_only_observed_store_sequences() {
        use crate::proto::sql::v1::ServiceClient;
        use connectrpc::client::{ClientConfig, HttpClient};

        for (observed_sequence, min_sequence_number) in [(0, Some(0)), (73, Some(61))] {
            let transport = ObservedRangeTransport {
                requests: Arc::new(AtomicUsize::new(0)),
                sequence_number: observed_sequence,
            };
            let store = StoreClient::builder()
                .url("http://observed-store.test")
                .client_transport(transport.clone())
                .retry_config(exoware_sdk::RetryConfig::disabled())
                .build()
                .unwrap();
            let schema = KvSchema::new(store.unprefixed())
                .table(
                    "observed",
                    vec![TableColumnConfig::new("id", DataType::Int64, false)],
                    vec!["id".to_string()],
                    vec![],
                )
                .unwrap();
            let server = Arc::new(SqlServer::new(schema).unwrap());
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .unwrap()
                .tap_io(set_tcp_nodelay);
            let address = listener.local_addr().unwrap();
            let app = axum::Router::new().fallback_service(sql_stack(server));
            let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let client = ServiceClient::new(
                HttpClient::plaintext(),
                ClientConfig::new(format!("http://{address}").parse().unwrap()),
            );

            for required_sequence in [None, Some(0), Some(u64::MAX)] {
                let response = client
                    .query(QueryRequest {
                        sql: "SELECT 1".into(),
                        min_sequence_number: required_sequence,
                        ..Default::default()
                    })
                    .await
                    .unwrap()
                    .into_owned();
                assert_eq!(response.sequence_number, None, "{required_sequence:?}");
            }
            assert_eq!(transport.requests.load(Ordering::SeqCst), 0);

            let response = client
                .query(QueryRequest {
                    sql: "SELECT id FROM observed".into(),
                    min_sequence_number,
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_owned();
            assert_eq!(response.sequence_number, Some(observed_sequence));
            assert_eq!(transport.requests.load(Ordering::SeqCst), 1);
            task.abort();
        }
    }

    #[tokio::test]
    async fn query_encoding_preserves_computed_result_types() {
        use crate::proto::sql::v1::ServiceClient;
        use connectrpc::client::{ClientConfig, HttpClient};

        let schema =
            KvSchema::new(exoware_sdk::StoreClient::new("http://127.0.0.1:1").unprefixed());
        let server = Arc::new(SqlServer::new(schema).unwrap());
        let layouts = ipc_layout_batch();
        server
            .context()
            .register_table(
                "layouts",
                Arc::new(
                    MemTable::try_new(
                        layouts.schema(),
                        vec![vec![layouts.slice(0, 1), layouts.slice(1, 2)]],
                    )
                    .unwrap(),
                ),
            )
            .unwrap();
        let zero_columns = RecordBatch::try_new_with_options(
            Arc::new(Schema::empty()),
            vec![],
            &RecordBatchOptions::new().with_row_count(Some(3)),
        )
        .unwrap();
        server
            .context()
            .register_table(
                "zero_columns",
                Arc::new(
                    MemTable::try_new(zero_columns.schema(), vec![vec![zero_columns]]).unwrap(),
                ),
            )
            .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .tap_io(set_tcp_nodelay);
        let address = listener.local_addr().unwrap();
        let app = axum::Router::new().fallback_service(sql_stack(server.clone()));
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = ServiceClient::new(
            HttpClient::plaintext(),
            ClientConfig::new(format!("http://{address}").parse().unwrap()),
        );
        let computed = r#"SELECT
            to_timestamp_seconds(1) AS seconds,
            to_timestamp_millis(1) AS milliseconds,
            to_timestamp_micros(1) AS microseconds,
            to_timestamp_nanos(1735689600123456789) AS nanoseconds,
            arrow_cast(to_timestamp_nanos(1735689600123456789), 'Timestamp(Nanosecond, Some("UTC"))') AS zoned,
            CAST(1 AS DECIMAL(10, 0)) AS decimal_integer,
            CAST(0.01 AS DECIMAL(10, 2)) AS decimal_fraction,
            arrow_cast(-12345, 'Decimal64(12, 2)') AS decimal64_negative,
            CAST(-7 AS TINYINT) AS tiny,
            CAST(-300 AS SMALLINT) AS small,
            named_struct('value', 42, 'missing', CAST(NULL AS TEXT)) AS nested,
            map(['a', 'b'], [1, NULL]) AS mapping,
            INTERVAL '1 month 2 days 3 seconds' AS duration,
            arrow_cast(100000001, 'Date32') AS date32_far,
            arrow_cast(-100000001, 'Date32') AS date32_negative,
            arrow_cast(8640000086400000, 'Date64') AS date64_far,
            arrow_cast(9223372036854775807, 'Timestamp(Second, None)') AS seconds_extreme"#;
        for (name, sql) in [
            ("computed.arrow", computed.to_string()),
            ("layouts.arrow", "SELECT * FROM layouts".to_string()),
            ("empty.arrow", format!("{computed} WHERE FALSE")),
            (
                "zero_columns.arrow",
                "SELECT * FROM zero_columns".to_string(),
            ),
            (
                "duplicates.arrow",
                "SELECT a.id, b.id FROM (VALUES (1)) a(id) CROSS JOIN (VALUES ('two')) b(id)"
                    .to_string(),
            ),
        ] {
            let frame = server.context().sql(&sql).await.unwrap();
            let stream = frame.execute_stream().await.unwrap();
            let schema = stream.schema();
            let expected: Vec<_> = stream.try_collect().await.unwrap();
            let response = client
                .query(QueryRequest {
                    sql,
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_owned();
            let reader = StreamReader::try_new(response.results.as_ref(), None).unwrap();
            assert_eq!(reader.schema(), schema, "{name}");
            let actual = reader.collect::<Result<Vec<_>, _>>().unwrap();
            assert_eq!(
                concat_batches(&schema, &actual).unwrap(),
                concat_batches(&schema, &expected).unwrap(),
                "{name}"
            );
            check_ipc_fixture(name, &response.results);
        }
        task.abort();
    }

    #[tokio::test]
    async fn remote_writes_other_than_insert_into_are_rejected() {
        let ctx = DataFusionContext::new();
        for name in ["target", "source"] {
            let batch = predicate_batch();
            ctx.register_table(
                name,
                Arc::new(MemTable::try_new(batch.schema(), vec![vec![batch]]).unwrap()),
            )
            .unwrap();
        }
        let verify = async |sql: &str| {
            let plan = ctx.state().create_logical_plan(sql).await.unwrap();
            verify_remote_plan(&plan)
        };

        // Writes other than INSERT INTO are rejected, even INSERT OVERWRITE and REPLACE INTO.
        for sql in [
            "DELETE FROM target WHERE id = 1",
            "UPDATE target SET status = 'x' WHERE id = 1",
            "TRUNCATE TABLE target",
            "MERGE INTO target USING source ON target.id = source.id WHEN MATCHED THEN DELETE",
            "INSERT OVERWRITE target VALUES (5, 'x')",
            "REPLACE INTO target VALUES (5, 'x')",
        ] {
            assert!(verify(sql).await.is_err(), "{sql}");
        }

        // INSERT INTO the same table passes, so the rejections come from the write kind.
        verify("INSERT INTO target VALUES (5, 'x')").await.unwrap();
    }

    #[tokio::test]
    async fn remote_statements_that_change_shared_state_are_rejected() {
        let ctx = DataFusionContext::new();
        let batch = predicate_batch();
        ctx.register_table(
            "target",
            Arc::new(MemTable::try_new(batch.schema(), vec![vec![batch]]).unwrap()),
        )
        .unwrap();
        let verify = async |sql: &str| {
            let plan = ctx.state().create_logical_plan(sql).await.unwrap();
            verify_remote_plan(&plan)
        };

        // Each statement changes a setting, a function, or a prepared statement that every
        // caller would see, or starts or ends a transaction, alone or inside another statement.
        for sql in [
            "SET datafusion.execution.target_partitions = 2048",
            "SET datafusion.execution.batch_size = 17",
            "SET TIME ZONE = 'America/New_York'",
            "RESET datafusion.execution.target_partitions",
            "PREPARE item AS SELECT id FROM target",
            "DEALLOCATE item",
            "CREATE FUNCTION double(BIGINT) RETURNS BIGINT RETURN $1 + $1",
            "DROP FUNCTION count",
            "START TRANSACTION",
            "COMMIT",
            "ROLLBACK",
            "EXPLAIN SET datafusion.execution.batch_size = 17",
            "EXPLAIN PREPARE item AS SELECT id FROM target",
            "PREPARE setter AS SET datafusion.execution.batch_size = 17",
            "EXPLAIN EXECUTE item(1)",
            "EXPLAIN ANALYZE EXECUTE item(1)",
        ] {
            assert!(verify(sql).await.is_err(), "{sql}");
        }

        // Statements that read, insert, or run a prepared statement pass.
        for sql in [
            "SELECT count(*) FROM target",
            "EXPLAIN ANALYZE SELECT id FROM target",
            "DESCRIBE target",
            "INSERT INTO target VALUES (5, 'x')",
            "EXECUTE item(1)",
        ] {
            verify(sql)
                .await
                .unwrap_or_else(|error| panic!("{sql}: {error}"));
        }
    }

    /// Serves `server` on a local port and returns a client for it.
    async fn serve(
        server: Arc<SqlServer>,
    ) -> (
        crate::proto::sql::v1::ServiceClient<connectrpc::client::HttpClient>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .tap_io(set_tcp_nodelay);
        let address = listener.local_addr().unwrap();
        let app = axum::Router::new().fallback_service(sql_stack(server));
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = crate::proto::sql::v1::ServiceClient::new(
            connectrpc::client::HttpClient::plaintext(),
            connectrpc::client::ClientConfig::new(format!("http://{address}").parse().unwrap()),
        );
        (client, task)
    }

    #[tokio::test]
    async fn query_rejects_statements_nested_past_the_limits() {
        use crate::nesting::{
            FILTER_COST, JOIN_COST, MAX_QUERY_DEPTH, MAX_RELATIONS, MAX_TYPE_DEPTH, NESTING_BUDGET,
            NESTING_COST, OPERATOR_COST, PLAN_BUDGET,
        };

        let schema = KvSchema::new(StoreClient::new("http://127.0.0.1:1").unprefixed());
        let server = Arc::new(SqlServer::new(schema).unwrap());
        let batch = predicate_batch();
        server
            .context()
            .register_table(
                "items",
                Arc::new(MemTable::try_new(batch.schema(), vec![vec![batch]]).unwrap()),
            )
            .unwrap();
        let (client, task) = serve(server).await;
        let query = async |sql: String| {
            client
                .query(QueryRequest {
                    sql,
                    ..Default::default()
                })
                .await
        };
        let wrap = |prefix: &str, body: &str, suffix: &str, times: usize| {
            format!("{}{body}{}", prefix.repeat(times), suffix.repeat(times))
        };

        // Each shape builds a statement from a count, with the largest count the limits
        // accept. The statement at that count is planned and run, on a 2 MiB test thread like
        // the 2 MiB stack of a server worker, and one more is rejected.
        let operators = (NESTING_BUDGET - NESTING_COST) / OPERATOR_COST;
        let levels = NESTING_BUDGET / NESTING_COST - 1;
        let keys = (NESTING_BUDGET - 2 * NESTING_COST - 2 * OPERATOR_COST) / OPERATOR_COST + 1;
        let whens = (NESTING_BUDGET - 2 * NESTING_COST - OPERATOR_COST) / OPERATOR_COST;
        // A projection and the relation it reads enclose each chain of plan steps.
        let steps = PLAN_BUDGET - 2;
        // The subquery below is a name, a projection of one level, an aggregation of one
        // level, a filter of one level, and a named table.
        let subquery = 1 + 2 + (JOIN_COST + 1) + (FILTER_COST + 1) + 2;
        type Shape<'a> = Box<dyn Fn(usize) -> String + 'a>;
        let shapes: [(usize, Shape<'_>); 23] = [
            (
                operators,
                Box::new(|n| format!("SELECT id{} FROM items", "+id".repeat(n))),
            ),
            (
                operators,
                Box::new(|n| format!("SELECT status{} FROM items", " || ','".repeat(n))),
            ),
            (
                operators,
                Box::new(|n| {
                    let terms = vec!["id > 0"; n].join(" AND ");
                    format!("SELECT id FROM items WHERE {terms}")
                }),
            ),
            (
                keys,
                Box::new(|n| {
                    let keys: Vec<_> = (0..n)
                        .map(|key| format!("(id = {key} AND status = '{key}')"))
                        .collect();
                    format!("SELECT id FROM items WHERE {}", keys.join(" OR "))
                }),
            ),
            (
                levels,
                Box::new(|n| format!("SELECT {} FROM items", wrap("abs(", "id", ")", n))),
            ),
            (
                levels,
                Box::new(|n| format!("SELECT {} FROM items", wrap("(", "id", ")", n))),
            ),
            (
                whens,
                Box::new(|n| {
                    let whens: String = (0..n)
                        .map(|when| format!(" WHEN id = {when} THEN false"))
                        .collect();
                    format!("SELECT CASE{whens} END FROM items")
                }),
            ),
            (
                steps,
                Box::new(|n| format!("SELECT 1{}", " UNION ALL SELECT 1".repeat(n))),
            ),
            (
                steps / (JOIN_COST + 1),
                Box::new(|n| {
                    let more = " UNION SELECT id FROM items".repeat(n);
                    format!("SELECT id FROM items{more}")
                }),
            ),
            (
                steps / (2 * JOIN_COST),
                Box::new(|n| {
                    let more = " INTERSECT SELECT id FROM items".repeat(n);
                    format!("SELECT id FROM items{more}")
                }),
            ),
            (
                (steps - 1) / (JOIN_COST + 1),
                Box::new(|n| {
                    let joins: String = (1..=n)
                        .map(|i| format!(" JOIN items a{i} ON a{i}.id = a0.id"))
                        .collect();
                    format!("SELECT a0.id FROM items a0{joins}")
                }),
            ),
            (
                steps / 2,
                Box::new(|n| {
                    let tables: String = (1..n)
                        .map(|i| format!(", c{i} AS (SELECT id FROM c{})", i - 1))
                        .collect();
                    format!(
                        "WITH c0 AS (SELECT id FROM items){tables} SELECT id FROM c{}",
                        n - 1
                    )
                }),
            ),
            (
                steps / 3,
                Box::new(|n| {
                    let tables: String = (1..n)
                        .map(|i| format!(", c{i} AS (SELECT id + 1 AS id FROM c{})", i - 1))
                        .collect();
                    format!(
                        "WITH c0 AS (SELECT id + 1 AS id FROM items){tables} SELECT id FROM c{}",
                        n - 1
                    )
                }),
            ),
            (
                steps,
                Box::new(|n| {
                    let renames: String = (0..n).map(|i| format!(" |> AS a{i}")).collect();
                    format!("SELECT id FROM items{renames}")
                }),
            ),
            (
                steps / (FILTER_COST + 1),
                Box::new(|n| {
                    let filters: String = (0..n).map(|i| format!(" |> WHERE id > -{i}")).collect();
                    format!("SELECT id FROM items{filters}")
                }),
            ),
            (
                steps / (JOIN_COST + 2),
                Box::new(|n| {
                    let windows: Vec<_> = (0..n)
                        .map(|i| format!("count(*) OVER (ORDER BY id + {i})"))
                        .collect();
                    format!("SELECT {} FROM items", windows.join(", "))
                }),
            ),
            (
                (PLAN_BUDGET - 1 - subquery) / JOIN_COST,
                Box::new(|n| {
                    let subqueries: Vec<_> = (0..n)
                        .map(|i| format!("(SELECT max(i.id) + {i} FROM items i WHERE i.id = o.id)"))
                        .collect();
                    format!("SELECT {} FROM items o", subqueries.join(", "))
                }),
            ),
            (
                MAX_RELATIONS.ilog(4) as usize,
                Box::new(|n| {
                    let tables: String = (1..=n)
                        .map(|i| {
                            let last = i - 1;
                            format!(
                                ", c{i} AS (SELECT a.x FROM c{last} a, c{last} b, c{last} c, \
                                 c{last} d)"
                            )
                        })
                        .collect();
                    format!("WITH c0 AS (SELECT 1 AS x){tables} SELECT count(*) FROM c{n}")
                }),
            ),
            (
                MAX_QUERY_DEPTH - 1,
                Box::new(|n| wrap("SELECT id FROM (", "SELECT id FROM items", ") d", n)),
            ),
            (
                MAX_QUERY_DEPTH - 1,
                Box::new(|n| format!("SELECT {}", wrap("(SELECT ", "max(id) FROM items", ")", n))),
            ),
            (
                MAX_TYPE_DEPTH,
                Box::new(|n| format!("SELECT CAST(NULL AS INT{})", "[]".repeat(n))),
            ),
            (
                MAX_TYPE_DEPTH,
                Box::new(|n| format!("SELECT CAST(NULL AS {})", wrap("ARRAY<", "INT", ">", n))),
            ),
            (
                MAX_TYPE_DEPTH,
                Box::new(|n| format!("SELECT arrow_cast(1, '{}')", wrap("List(", "Int64", ")", n))),
            ),
        ];
        for (accepted, shape) in shapes {
            let sql = shape(accepted);
            query(sql.clone())
                .await
                .unwrap_or_else(|error| panic!("{sql:.60} must run: {error}"));
            let sql = shape(accepted + 1);
            let error = query(sql.clone()).await.unwrap_err();
            assert_eq!(
                error.code,
                connectrpc::ErrorCode::InvalidArgument,
                "{sql:.60}: {error}"
            );
        }

        // Each statement is far past a limit. Planning or parsing it overflowed the stack or
        // did not finish, and the second is as long as a request may be.
        let whens: String = (0..800)
            .map(|when| format!(" WHEN id = {when} THEN false"))
            .collect();
        let fan: String = (1..=20)
            .map(|i| {
                let last = i - 1;
                format!(", c{i} AS (SELECT a.x FROM c{last} a, c{last} b, c{last} c)")
            })
            .collect();
        for (sql, what) in [
            (
                format!("SELECT id{} FROM items", "+id".repeat(2_047)),
                "expressions nested",
            ),
            (
                format!("SELECT 1{}", "+1".repeat(32_763)),
                "expressions nested",
            ),
            (
                format!("SELECT CASE{whens} END FROM items"),
                "expressions nested",
            ),
            (
                format!("SELECT 1{}", " UNION ALL SELECT 1".repeat(3_000)),
                "nested more than",
            ),
            (
                format!("SELECT 1 FROM items{}", ", items".repeat(8_000)),
                "relations",
            ),
            (
                format!("WITH c0 AS (SELECT 1 AS x){fan} SELECT count(*) FROM c20"),
                "relations",
            ),
            (
                format!("SELECT 1 AS x{}", " |> WHERE true".repeat(4_500)),
                "plans nested",
            ),
            (
                format!(
                    "WITH c0 AS (SELECT id FROM items){} SELECT id FROM c1500",
                    (1..=1_500)
                        .map(|i| format!(", c{i} AS (SELECT id FROM c{})", i - 1))
                        .collect::<String>()
                ),
                "plans nested",
            ),
            (
                format!(
                    "SELECT {} FROM items o",
                    (0..1_000)
                        .map(|i| format!("(SELECT max(i.id) + {i} FROM items i WHERE i.id = o.id)"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                "plans nested",
            ),
            (
                format!(
                    "{}SELECT 1{}",
                    "IF true THEN ".repeat(45),
                    "; END IF".repeat(45)
                ),
                "statements nested",
            ),
            (
                format!("{}SELECT 1", "EXPLAIN ".repeat(100)),
                "statements nested",
            ),
            (
                format!("SELECT NULL{}", "['a']".repeat(1_000)),
                "data types nested",
            ),
            (
                format!("SELECT CAST(NULL AS INT{})", "[]".repeat(1_577)),
                "data types nested",
            ),
            (
                format!("SELECT CAST(NULL AS {})", wrap("ARRAY<", "INT", ">", 3_583)),
                "data types nested",
            ),
            (
                format!(
                    "SELECT CAST(NULL AS {})",
                    wrap("STRUCT<a ", "INT", ">", 1_358)
                ),
                "data types nested",
            ),
            (
                format!(
                    "SELECT arrow_cast(1, '{}')",
                    wrap("List(", "Int64", ")", 1_577)
                ),
                "data types nested",
            ),
            (
                "SELECT arrow_cast(1, repeat('List(', 3000) || 'Int8' || repeat(')', 3000))"
                    .to_string(),
                "string literal",
            ),
        ] {
            let error = query(sql.clone()).await.unwrap_err();
            assert_eq!(
                error.code,
                connectrpc::ErrorCode::InvalidArgument,
                "{sql:.60}: {error}"
            );
            let message = error.message.unwrap_or_default();
            assert!(message.contains(what), "{sql:.60}: {message}");
        }

        // The server still answers.
        query("SELECT count(*) FROM items".to_string())
            .await
            .unwrap();
        task.abort();
    }

    #[tokio::test]
    async fn query_rpc_returns_internal_on_count_overflow_and_remains_usable() {
        use crate::{proto::sql::v1::ServiceClient, TableColumnConfig};
        use buffa::Message;
        use connectrpc::client::{ClientConfig, HttpClient};
        use datafusion::execution::{
            memory_pool::{FairSpillPool, MemoryPool, PeakRecordingPool},
            runtime_env::RuntimeEnvBuilder,
        };
        use exoware_sdk::{
            kv_codec::KvReducedValue, RangeReduceGroup, RangeReduceResponse, RangeReduceResult,
            StoreClient,
        };

        #[derive(Clone, Default)]
        struct OverflowReduceTransport {
            /// HTTP requests sent.
            calls: Arc<std::sync::atomic::AtomicUsize>,
            /// One per range, each with its range's params.
            requests: Arc<Mutex<Vec<exoware_sdk::query::ReduceRequest>>>,
            /// Whether both ranges' results share one frame, as a server sends them. Otherwise
            /// each range gets its own frame.
            one_frame: Arc<std::sync::atomic::AtomicBool>,
        }

        impl connectrpc::client::ClientTransport for OverflowReduceTransport {
            type ResponseBody = axum::body::Body;
            type Error = ConnectError;

            fn send(
                &self,
                request: axum::http::Request<connectrpc::client::ClientBody>,
            ) -> connectrpc::client::BoxFuture<
                'static,
                Result<axum::http::Response<Self::ResponseBody>, Self::Error>,
            > {
                let transport = self.clone();
                Box::pin(async move {
                    assert_eq!(request.uri().path(), "/store.query.v1.Service/ReduceMany");
                    let body = axum::body::to_bytes(
                        axum::body::Body::new(request.into_body()),
                        usize::MAX,
                    )
                    .await
                    .unwrap();
                    transport
                        .calls
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let ranges = crate::tests::decode_reduce_many_request(&body);
                    transport
                        .requests
                        .lock()
                        .unwrap()
                        .extend(ranges.iter().cloned());
                    let results = ranges
                        .iter()
                        .enumerate()
                        .map(|(range, request)| {
                            let average = request.params.reducers.iter().any(|reducer| {
                                reducer.op.as_known()
                                    == Some(exoware_sdk::query::RangeReduceOp::SumField)
                            });
                            // The first range's count overflows once the second is merged.
                            let count = match (range, average) {
                                (0, true) => u64::MAX,
                                (0, false) => i64::MAX as u64,
                                _ => 1,
                            };
                            let results = request
                                .params
                                .reducers
                                .iter()
                                .map(|reducer| {
                                    let value = match reducer.op.as_known().unwrap() {
                                        exoware_sdk::query::RangeReduceOp::CountAll
                                        | exoware_sdk::query::RangeReduceOp::CountField => {
                                            KvReducedValue::UInt64(count)
                                        }
                                        exoware_sdk::query::RangeReduceOp::SumField => {
                                            KvReducedValue::Float64(1.0)
                                        }
                                        other => panic!("unexpected reducer {other:?}"),
                                    };
                                    RangeReduceResult { value: Some(value) }
                                })
                                .collect();
                            let response = if request.params.group_by.is_empty() {
                                RangeReduceResponse {
                                    results,
                                    groups: vec![],
                                }
                            } else {
                                RangeReduceResponse {
                                    results: vec![],
                                    groups: vec![RangeReduceGroup {
                                        group_values: vec![Some(KvReducedValue::Int64(7))],
                                        results,
                                    }],
                                }
                            };
                            let (results, groups) = exoware_sdk::to_proto_reduce_response(response);
                            exoware_sdk::query::ReduceManyResult {
                                range_index: range as u32,
                                results,
                                groups,
                                ..Default::default()
                            }
                        })
                        .collect::<Vec<_>>();
                    let one_frame = transport
                        .one_frame
                        .load(std::sync::atomic::Ordering::SeqCst);
                    let frames = if one_frame {
                        vec![results]
                    } else {
                        results.into_iter().map(|result| vec![result]).collect()
                    };
                    let mut body = Vec::new();
                    for results in frames {
                        let frame = exoware_sdk::query::ReduceManyFrame {
                            results,
                            detail: Some(exoware_sdk::query::Detail {
                                sequence_number: 7,
                                ..Default::default()
                            })
                            .into(),
                            ..Default::default()
                        };
                        body.extend_from_slice(
                            &connectrpc::envelope::Envelope::data(frame.encode_to_bytes()).encode(),
                        );
                    }
                    body.extend_from_slice(
                        &connectrpc::envelope::Envelope::end_stream(Bytes::from_static(b"{}"))
                            .encode(),
                    );
                    Ok(axum::http::Response::builder()
                        .header("content-type", "application/connect+proto")
                        .body(axum::body::Body::from(body))
                        .unwrap())
                })
            }
        }

        let transport = OverflowReduceTransport::default();
        let client = StoreClient::builder()
            .url("http://faulty-store.test")
            .client_transport(transport.clone())
            .retry_config(exoware_sdk::RetryConfig::disabled())
            .build()
            .unwrap();
        let schema = KvSchema::new(client.unprefixed())
            .table(
                "counts",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("category", DataType::Int64, false),
                    TableColumnConfig::new("value", DataType::Float64, true),
                ],
                vec!["id".to_string()],
                vec![],
            )
            .unwrap();
        let mut server = SqlServer::new(schema).unwrap();
        let pool = Arc::new(PeakRecordingPool::new(Arc::new(FairSpillPool::new(
            8 * 1024 * 1024,
        ))));
        let runtime = RuntimeEnvBuilder::new()
            .with_memory_pool(pool.clone())
            .build_arc()
            .unwrap();
        let ctx = SqlContext::builder(server.store.clone())
            .with_config(datafusion::prelude::SessionConfig::new().with_target_partitions(1))
            .with_runtime_env(runtime)
            .build();
        ctx.register_table(
            "counts",
            server.context().table_provider("counts").await.unwrap(),
        )
        .unwrap();
        server.ctx = Arc::new(ctx);
        let server = Arc::new(server);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .tap_io(set_tcp_nodelay);
        let address = listener.local_addr().unwrap();
        let app = axum::Router::new().fallback_service(sql_stack(server));
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = ServiceClient::new(
            HttpClient::plaintext(),
            ClientConfig::new(format!("http://{address}").parse().unwrap())
                .with_default_timeout(std::time::Duration::from_secs(5)),
        );
        // The overflow must fail the query however the Store packs the two partial counts.
        for aggregate in ["COUNT(*)", "AVG(value)"] {
            for (grouped, one_frame) in [(true, false), (true, true), (false, false), (false, true)]
            {
                transport
                    .one_frame
                    .store(one_frame, std::sync::atomic::Ordering::SeqCst);
                transport.requests.lock().unwrap().clear();
                transport
                    .calls
                    .store(0, std::sync::atomic::Ordering::SeqCst);
                pool.reset_peak();
                let (key, group_by) = if grouped {
                    ("category, ", " GROUP BY category")
                } else {
                    ("", "")
                };
                let sql =
                    format!("SELECT {key}{aggregate} FROM counts WHERE id IN (1, 3){group_by}");
                let error = client
                    .query(QueryRequest {
                        sql: sql.clone(),
                        ..Default::default()
                    })
                    .await
                    .unwrap_err();
                assert_eq!(
                    error.code,
                    connectrpc::ErrorCode::Internal,
                    "{sql}: {error}"
                );
                assert_eq!(
                    error.message.as_deref(),
                    Some("SQL query execution panicked"),
                    "{sql}"
                );
                assert_eq!(pool.reserved(), 0, "query reservation after panic: {sql}");
                // With a frame per range, the first range's partial reaches the final
                // aggregate on its own before the second overflows it.
                if grouped && !one_frame {
                    assert!(
                        pool.peak_reserved() > 0,
                        "first partial must reach Final aggregation: {sql}"
                    );
                }
                {
                    let requests = transport.requests.lock().unwrap();
                    assert_eq!(
                        transport.calls.load(std::sync::atomic::Ordering::SeqCst),
                        1,
                        "{sql}"
                    );
                    assert_eq!(requests.len(), 2, "{sql}: {requests:?}");
                    assert!(
                        requests[0].end < requests[1].start,
                        "disjoint ranges: {sql}"
                    );
                    assert_eq!(requests[0].params, requests[1].params, "{sql}");
                    // Both ranges travel in one ReduceMany request with no floor.
                    assert_eq!(requests[0].min_sequence_number, None);
                    assert_eq!(requests[1].min_sequence_number, None);
                    assert_eq!(requests[0].params.group_by.len(), usize::from(grouped));
                }
                let response = client
                    .query(QueryRequest {
                        sql: "SELECT 1".into(),
                        ..Default::default()
                    })
                    .await
                    .unwrap()
                    .into_owned();
                let batch = StreamReader::try_new(response.results.as_ref(), None)
                    .unwrap()
                    .next()
                    .unwrap()
                    .unwrap();
                assert_eq!(batch.num_rows(), 1);
                assert_eq!(
                    batch
                        .column(0)
                        .as_any()
                        .downcast_ref::<Int64Array>()
                        .unwrap()
                        .value(0),
                    1
                );
                assert_eq!(transport.requests.lock().unwrap().len(), 2);
            }
        }
        let error = client
            .query(QueryRequest {
                sql: "SELECT FROM".into(),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(error.code, connectrpc::ErrorCode::InvalidArgument);
        task.abort();
    }

    #[tokio::test]
    async fn query_results_stop_at_the_encoded_size_limit() {
        // Encoding abandons the stream at the first batch that passes the limit.
        let batch = RecordBatch::try_from_iter([(
            "value",
            Arc::new(Int64Array::from_iter_values(0..1024)) as ArrayRef,
        )])
        .unwrap();
        let copies = |count: usize, pulled: &Arc<AtomicUsize>| -> SendableRecordBatchStream {
            let batches = stream::iter((0..count).map({
                let (batch, pulled) = (batch.clone(), pulled.clone());
                move |_| {
                    pulled.fetch_add(1, Ordering::Relaxed);
                    Ok(batch.clone())
                }
            }));
            Box::pin(RecordBatchStreamAdapter::new(batch.schema(), batches))
        };
        let pulled = Arc::new(AtomicUsize::new(0));
        let Err(error) = encode_query_results(copies(3, &pulled), 1024).await else {
            panic!("an 8 KiB batch must not encode under a 1 KiB limit");
        };
        assert_eq!(error.code, connectrpc::ErrorCode::ResourceExhausted);
        assert_eq!(pulled.load(Ordering::Relaxed), 1);

        // The limit counts the bytes of every batch written so far. A complete stream of one
        // batch fits it, and the second of three batches passes it.
        let one = encode_query_results(copies(1, &Arc::default()), MAX_CONNECTRPC_BODY_BYTES)
            .await
            .unwrap();
        let pulled = Arc::new(AtomicUsize::new(0));
        let Err(error) = encode_query_results(copies(3, &pulled), one.len()).await else {
            panic!("three batches must not encode under the length of a stream of one");
        };
        assert_eq!(error.code, connectrpc::ErrorCode::ResourceExhausted);
        assert_eq!(pulled.load(Ordering::Relaxed), 2);

        // The limit covers the complete stream, including its end-of-stream marker.
        let ctx = DataFusionContext::new();
        let encode = async |limit| {
            let batches = ctx
                .sql("SELECT value FROM generate_series(1, 100000)")
                .await
                .unwrap()
                .execute_stream()
                .await
                .unwrap();
            encode_query_results(batches, limit).await
        };
        let results = encode(MAX_CONNECTRPC_BODY_BYTES).await.unwrap();
        let rows: usize = StreamReader::try_new(results.as_slice(), None)
            .unwrap()
            .map(|batch| batch.unwrap().num_rows())
            .sum();
        assert_eq!(rows, 100_000);
        assert_eq!(encode(results.len()).await.unwrap(), results);
        let Err(error) = encode(results.len() - 1).await else {
            panic!("a stream one byte longer than its limit must not encode");
        };
        assert_eq!(error.code, connectrpc::ErrorCode::ResourceExhausted);
    }

    #[tokio::test]
    async fn query_parse_errors_map_to_invalid_argument() {
        let ctx = DataFusionContext::new();
        let DataFusionError::SQL(parser_error, _) = ctx.sql("SELECT FROM").await.unwrap_err()
        else {
            panic!("malformed SQL did not return a parser error");
        };
        let expected_message = parser_error.to_string();
        for backtrace in [None, Some("backtrace ...".to_string())] {
            let connect_error =
                datafusion_error_to_connect(DataFusionError::SQL(parser_error.clone(), backtrace));
            assert_eq!(connect_error.code, connectrpc::ErrorCode::InvalidArgument);
            assert_eq!(
                connect_error.message.as_deref(),
                Some(expected_message.as_str()),
            );
        }
    }

    #[tokio::test]
    async fn wrapped_planning_errors_map_to_invalid_argument() {
        let ctx = DataFusionContext::new();
        for sql in ["SELECT * FROM nope", "SELECT 1 + 'a'", "SELECT 1 LIMIT 'x'"] {
            let query_error = match ctx.sql(sql).await {
                Ok(frame) => frame.create_physical_plan().await.unwrap_err(),
                Err(err) => err,
            };
            assert!(
                matches!(
                    query_error,
                    DataFusionError::Diagnostic(..) | DataFusionError::Context(..)
                ),
                "{sql}: {query_error:?}"
            );
            let DataFusionError::Plan(expected_message) = query_error.find_root() else {
                panic!("{sql}: {query_error:?}");
            };
            let expected_message = expected_message.clone();
            let connect_error = datafusion_error_to_connect(query_error);
            assert_eq!(
                connect_error.code,
                connectrpc::ErrorCode::InvalidArgument,
                "{sql}"
            );
            assert_eq!(
                connect_error.message.as_deref(),
                Some(expected_message.as_str()),
                "{sql}"
            );
        }
    }

    #[test]
    fn wrapped_resource_exhaustion_maps_to_resource_exhausted() {
        let error =
            DataFusionError::ResourcesExhausted("memory pool is full".into()).context("sorting");
        assert_eq!(
            datafusion_error_to_connect(error).code,
            connectrpc::ErrorCode::ResourceExhausted
        );
    }

    #[test]
    fn too_many_insert_entries_map_to_invalid_argument() {
        // The mapping finds a PutTooLarge beneath a context layer.
        let error = DataFusionError::External(Box::new(PutTooLarge {
            entries: 3,
            max_entries: 2,
        }))
        .context("writing items");
        let error = datafusion_error_to_connect(error);
        assert_eq!(error.code, connectrpc::ErrorCode::InvalidArgument);
        assert_eq!(
            error.message.as_deref(),
            Some("put has 3 entries, exceeding the limit of 2")
        );
    }

    #[test]
    fn failed_store_calls_keep_their_codes_in_an_execute() {
        // A malformed Store response and a Store internal error stay the server's faults.
        for store_error in [
            exoware_sdk::ClientError::WireFormat("truncated frame".into()),
            exoware_sdk::ClientError::Rpc(Box::new(ConnectError::internal("store fault"))),
        ] {
            let error = DataFusionError::External(Box::new(store_error)).context("executing p");
            assert_eq!(
                execute_error_to_connect(error).code,
                connectrpc::ErrorCode::Internal
            );
        }
    }

    #[test]
    fn internal_errors_stay_internal_in_an_execute() {
        let bug = DataFusionError::Internal("unexpected plan".into()).context("executing p");
        assert_eq!(
            execute_error_to_connect(bug).code,
            connectrpc::ErrorCode::Internal
        );

        // The general mapping makes an unknown name internal, but in an EXECUTE it is the
        // caller's error.
        let unknown = DataFusionError::Execution("Prepared statement 'p' does not exist".into());
        assert_eq!(
            execute_error_to_connect(unknown).code,
            connectrpc::ErrorCode::InvalidArgument
        );
    }

    #[test]
    fn field_lengths_count_code_points() {
        // Each "é" is one code point encoded in two bytes.
        assert!(validate_field_length("table", &"é".repeat(255), 1, 255).is_ok());
        let error = validate_field_length("table", &"é".repeat(256), 1, 255).unwrap_err();
        assert_eq!(error.code, connectrpc::ErrorCode::InvalidArgument);
    }

    enum ControlledEvent {
        Frame(u64),
        End,
        Error,
    }

    struct ControlledInput {
        events: VecDeque<ControlledEvent>,
        polls: Arc<AtomicUsize>,
    }

    impl Stream for ControlledInput {
        type Item = Result<StoreBatch, ConnectError>;

        fn poll_next(
            mut self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            self.polls.fetch_add(1, Ordering::SeqCst);
            match self.events.pop_front() {
                Some(ControlledEvent::Frame(sequence_number)) => {
                    std::task::Poll::Ready(Some(Ok(StoreBatch {
                        sequence_number,
                        entries: Vec::new(),
                    })))
                }
                Some(ControlledEvent::End) => std::task::Poll::Ready(None),
                Some(ControlledEvent::Error) => {
                    std::task::Poll::Ready(Some(Err(ConnectError::internal("upstream failed"))))
                }
                None => std::task::Poll::Pending,
            }
        }
    }

    fn controlled_input(
        events: impl IntoIterator<Item = ControlledEvent>,
    ) -> (ControlledInput, Arc<AtomicUsize>) {
        let polls = Arc::new(AtomicUsize::new(0));
        (
            ControlledInput {
                events: events.into_iter().collect(),
                polls: polls.clone(),
            },
            polls,
        )
    }

    fn response(sequence_number: u64) -> SubscribeResponse {
        SubscribeResponse {
            sequence_number,
            ..Default::default()
        }
    }

    fn next_ready(
        stream: &mut BatchPredicateStream,
    ) -> Option<Result<SubscribeResponse, ConnectError>> {
        stream
            .next()
            .now_or_never()
            .expect("stream should be ready")
    }

    #[test]
    fn prefetches_one_frame_before_evaluation_and_preserves_order() {
        let (input, polls) = controlled_input([
            ControlledEvent::Frame(1),
            ControlledEvent::Frame(2),
            ControlledEvent::Frame(3),
            ControlledEvent::End,
        ]);
        let evaluation_polls = polls.clone();
        let started = Arc::new(Mutex::new(Vec::new()));
        let evaluations = started.clone();
        let mut output = BatchPredicateStream::with_evaluator(input, move |frame| {
            assert_eq!(
                evaluation_polls.load(Ordering::SeqCst),
                frame.sequence_number as usize + 1,
                "one later frame must be polled before evaluation",
            );
            evaluations.lock().unwrap().push(frame.sequence_number);
            Ok(Some(response(frame.sequence_number)))
        });
        for sequence in 1..=3 {
            assert_eq!(
                next_ready(&mut output).unwrap().unwrap().sequence_number,
                sequence
            );
            assert_eq!(started.lock().unwrap().len(), sequence as usize);
        }
        assert!(next_ready(&mut output).is_none());
        assert!(next_ready(&mut output).is_none());
        assert_eq!(polls.load(Ordering::SeqCst), 4);
    }

    #[test]
    fn filtered_frame_advances_to_staged_frame() {
        let (input, polls) = controlled_input([
            ControlledEvent::Frame(1),
            ControlledEvent::Frame(2),
            ControlledEvent::End,
        ]);
        let mut output = BatchPredicateStream::with_evaluator(input, |frame| {
            Ok((frame.sequence_number == 2).then(|| response(frame.sequence_number)))
        });
        assert_eq!(next_ready(&mut output).unwrap().unwrap().sequence_number, 2);
        assert!(next_ready(&mut output).is_none());
        assert_eq!(polls.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn upstream_error_follows_the_preceding_frame_and_fuses() {
        let (input, polls) = controlled_input([
            ControlledEvent::Frame(1),
            ControlledEvent::Error,
            ControlledEvent::Frame(2),
        ]);
        let mut output = BatchPredicateStream::with_evaluator(input, |frame| {
            Ok(Some(response(frame.sequence_number)))
        });
        assert_eq!(next_ready(&mut output).unwrap().unwrap().sequence_number, 1);
        assert!(next_ready(&mut output).unwrap().is_err());
        assert!(next_ready(&mut output).is_none());
        assert_eq!(polls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn predicate_error_discards_the_staged_frame_and_fuses() {
        let (input, polls) = controlled_input([
            ControlledEvent::Frame(1),
            ControlledEvent::Frame(2),
            ControlledEvent::Frame(3),
        ]);
        let mut output = BatchPredicateStream::with_evaluator(input, |frame| {
            assert_eq!(frame.sequence_number, 1);
            Err(ConnectError::internal("predicate failed"))
        });
        assert!(next_ready(&mut output).unwrap().is_err());
        assert!(next_ready(&mut output).is_none());
        assert_eq!(polls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn rejected_frames_yield_and_cancellation_drops_upstream() {
        let (input, polls) = controlled_input(
            (0..MAX_FILTERED_FRAMES_PER_POLL + 2).map(|seq| ControlledEvent::Frame(seq as u64)),
        );
        let mut output = BatchPredicateStream::with_evaluator(input, |_| Ok(None));
        assert!(output.next().now_or_never().is_none());
        assert_eq!(
            polls.load(Ordering::SeqCst),
            MAX_FILTERED_FRAMES_PER_POLL + 1
        );
        assert_eq!(Arc::strong_count(&polls), 2);
        drop(output);
        assert_eq!(Arc::strong_count(&polls), 1);
    }

    fn predicate_batch() -> RecordBatch {
        RecordBatch::try_from_iter(vec![
            (
                "id",
                Arc::new(Int64Array::from(vec![1, 2, 3, 4])) as ArrayRef,
            ),
            (
                "status",
                Arc::new(StringArray::from(vec![
                    Some("12"),
                    Some("bad"),
                    None,
                    Some("30"),
                ])) as ArrayRef,
            ),
        ])
        .unwrap()
    }

    fn matching_ids(predicate: &Arc<dyn PhysicalExpr>, batch: &RecordBatch) -> Vec<i64> {
        let filtered = batch_filter(batch, predicate).unwrap();
        filtered
            .column(0)
            .as_any()
            .downcast_ref::<Int64Array>()
            .unwrap()
            .values()
            .to_vec()
    }

    #[tokio::test]
    async fn subscription_scalar_predicates_match_sql_results() {
        use datafusion::datasource::MemTable;

        let batch = predicate_batch();
        let ctx = DataFusionContext::new();
        ctx.register_table(
            "orders",
            Arc::new(MemTable::try_new(batch.schema(), vec![vec![batch.clone()]]).unwrap()),
        )
        .unwrap();
        for sql in [
            "orders.id >= 2 AND orders.status IS NOT NULL",
            "TRY_CAST(status AS BIGINT) IS NULL",
            "CAST(id AS DOUBLE) / 2 > 1",
            "id IN (1, NULL, 4)",
            "status = '12' OR status IS NULL",
            "NULL",
            "CASE WHEN status IS NULL THEN true ELSE id > 3 END",
        ] {
            let predicate = compile_subscription_predicate(&ctx, &batch.schema(), "orders", sql)
                .unwrap()
                .unwrap();
            let native = ctx
                .sql(&format!("SELECT * FROM orders WHERE {sql}"))
                .await
                .unwrap()
                .collect()
                .await
                .unwrap();
            let expected: Vec<i64> = native
                .iter()
                .flat_map(|batch| {
                    batch
                        .column(0)
                        .as_any()
                        .downcast_ref::<Int64Array>()
                        .unwrap()
                        .values()
                        .to_vec()
                })
                .collect();
            assert_eq!(matching_ids(&predicate, &batch), expected, "{sql}");
            assert_eq!(matching_ids(&predicate, &batch), expected, "reused {sql}");
        }
    }

    #[test]
    fn subscription_rejects_non_scalar_and_non_boolean_predicates() {
        let ctx = DataFusionContext::new();
        let batch = predicate_batch();
        for sql in [
            "id + 1",
            "SUM(id) > 0",
            "row_number() OVER () > 0",
            "id = (SELECT 1)",
            "id IN (SELECT 1)",
            "EXISTS (SELECT 1)",
            "TRUE OR id = (SELECT 1)",
            "unnest([1, 2]) > 0",
            "id = $1",
            "missing.id = 1",
            "id >",
        ] {
            assert!(
                compile_subscription_predicate(&ctx, &batch.schema(), "orders", sql).is_err(),
                "accepted {sql}"
            );
        }
        assert!(
            compile_subscription_predicate(&ctx, &batch.schema(), "orders", "  ")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn subscription_rejects_predicates_that_call_async_functions() {
        let ctx = DataFusionContext::new();
        ctx.register_udf(crate::tests::async_identity());
        let batch = predicate_batch();
        let error = compile_subscription_predicate(
            &ctx,
            &batch.schema(),
            "orders",
            "async_identity(id) > 3",
        )
        .expect_err("a predicate that calls an async function must be refused");
        assert!(
            matches!(
                &error,
                DataFusionError::Plan(message)
                    if message == "subscription predicate cannot call an async function"
            ),
            "{error}"
        );
    }

    #[test]
    fn subscription_predicates_nest_up_to_the_limits() {
        use crate::nesting::{MAX_TYPE_DEPTH, NESTING_BUDGET, NESTING_COST, OPERATOR_COST};

        let ctx = DataFusionContext::new();
        let batch = predicate_batch();
        let compile =
            |sql: &str| compile_subscription_predicate(&ctx, &batch.schema(), "orders", sql);

        // The comparison is one more operator above the chain.
        let operators = (NESTING_BUDGET - NESTING_COST) / OPERATOR_COST;
        let chain = |operators: usize| format!("id{} > 0", "+1".repeat(operators));
        let predicate = compile(&chain(operators - 1)).unwrap().unwrap();
        assert_eq!(matching_ids(&predicate, &batch), vec![1, 2, 3, 4]);
        for (sql, what) in [
            (chain(operators), "expressions nested"),
            // The longest predicate a subscription may carry.
            (chain(2_043), "expressions nested"),
            (
                format!("id IN ({})", "SELECT 1 UNION ALL ".repeat(200) + "SELECT 1"),
                "nested more than",
            ),
            (
                format!("status{} IS NULL", "['a']".repeat(800)),
                "data types nested",
            ),
            (
                format!("CAST(id AS INT{}) IS NULL", "[]".repeat(MAX_TYPE_DEPTH + 1)),
                "data types nested",
            ),
            (
                format!(
                    "arrow_cast(id, '{}Int8{}') IS NULL",
                    "List(".repeat(600),
                    ")".repeat(600)
                ),
                "data types nested",
            ),
        ] {
            let error = compile(&sql).unwrap_err().to_string();
            assert!(error.contains(what), "{sql:.40}: {error}");
        }
    }

    #[test]
    fn subscription_quoted_table_names_are_resolved_without_sql_interpolation() {
        let ctx = DataFusionContext::new();
        let batch = predicate_batch();
        let predicate = compile_subscription_predicate(
            &ctx,
            &batch.schema(),
            "Order Events",
            "\"Order Events\".id = 2",
        )
        .unwrap()
        .unwrap();
        assert_eq!(matching_ids(&predicate, &batch), vec![2]);
    }

    #[test]
    fn subscription_evaluates_decoded_frames_and_preserves_their_sequence() {
        let ctx = DataFusionContext::new();
        let batch = predicate_batch();
        let schema =
            KvSchema::new(exoware_sdk::StoreClient::new("http://127.0.0.1:1").unprefixed())
                .table(
                    "orders",
                    vec![
                        crate::TableColumnConfig::new("id", DataType::Int64, false),
                        crate::TableColumnConfig::new("status", DataType::Utf8, true),
                    ],
                    vec!["id".to_string()],
                    vec![],
                )
                .unwrap();
        let table = &schema.tables()[0].1;
        let state = TableStream::new(table.model.clone(), table.index_specs.clone());
        let entries =
            crate::writer::encode_insert_entries(&batch, &table.model, &table.index_specs)
                .unwrap()
                .into_iter()
                .map(|(key, value)| StoreBatchEntry { key, value })
                .collect();
        let predicate = compile_subscription_predicate(
            &ctx,
            &batch.schema(),
            "orders",
            "TRY_CAST(status AS BIGINT) IS NULL",
        )
        .unwrap();
        let response = evaluate_batch(
            &state,
            predicate.as_ref(),
            StoreBatch {
                sequence_number: 42,
                entries,
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(response.sequence_number, 42);
        let reader = StreamReader::try_new(response.results.as_ref(), None).unwrap();
        assert_eq!(reader.schema(), state.model.schema);
        let batches = reader.collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(batches.len(), 1);
        let ids = batches[0]
            .column(0)
            .as_any()
            .downcast_ref::<Int64Array>()
            .unwrap();
        assert_eq!(ids.values().as_ref(), &[2, 3]);
        check_ipc_fixture("subscription.arrow", &response.results);

        let predicate = compile_subscription_predicate(
            &ctx,
            &batch.schema(),
            "orders",
            "CAST(status AS BIGINT) > 0",
        )
        .unwrap()
        .unwrap();
        assert!(batch_filter(&batch, &predicate).is_err());
    }

    #[test]
    fn subscription_time_is_bound_once_and_random_remains_volatile() {
        let ctx = DataFusionContext::new();
        let batch = predicate_batch();
        let predicate = compile_subscription_predicate(
            &ctx,
            &batch.schema(),
            "orders",
            "id > 0 AND now() = current_timestamp()",
        )
        .unwrap()
        .unwrap();
        assert_eq!(matching_ids(&predicate, &batch), vec![1, 2, 3, 4]);
        assert_eq!(matching_ids(&predicate, &batch), vec![1, 2, 3, 4]);
        assert!(!predicate.to_string().contains("now()"));
        assert!(!predicate.to_string().contains("current_timestamp()"));

        let random = compile_subscription_predicate(
            &ctx,
            &batch.schema(),
            "orders",
            "random() >= 0 AND random() < 1",
        )
        .unwrap()
        .unwrap();
        assert!(random.to_string().contains("random()"));
        assert_eq!(matching_ids(&random, &batch), vec![1, 2, 3, 4]);
        assert_eq!(matching_ids(&random, &batch), vec![1, 2, 3, 4]);
    }

    #[test]
    fn subscription_compiles_stable_functions_once_and_evaluates_volatile_functions_per_batch() {
        let batch = predicate_batch();
        for volatility in [Volatility::Stable, Volatility::Volatile] {
            let ctx = DataFusionContext::new();
            let calls = Arc::new(AtomicUsize::new(0));
            let evaluations = calls.clone();
            ctx.register_udf(create_udf(
                "count_evaluations",
                vec![],
                DataType::Boolean,
                volatility,
                Arc::new(move |_| {
                    evaluations.fetch_add(1, Ordering::SeqCst);
                    Ok(ColumnarValue::Scalar(
                        datafusion::common::ScalarValue::Boolean(Some(true)),
                    ))
                }),
            ));
            let predicate = compile_subscription_predicate(
                &ctx,
                &batch.schema(),
                "orders",
                "count_evaluations() AND id > 0",
            )
            .unwrap()
            .unwrap();
            let stable = volatility == Volatility::Stable;
            assert_eq!(calls.load(Ordering::SeqCst), usize::from(stable));
            for frame in 1..=2 {
                assert_eq!(matching_ids(&predicate, &batch), vec![1, 2, 3, 4]);
                assert_eq!(calls.load(Ordering::SeqCst), if stable { 1 } else { frame });
            }
        }
    }
}
