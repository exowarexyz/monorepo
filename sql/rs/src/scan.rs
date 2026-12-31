use crate::{
    builder::*, codec::*, diagnostics::*, filter::*, predicate::*, session::read_session, types::*,
};
use bytes::Bytes;
use datafusion::{
    arrow::{
        array::{as_boolean_array, Array},
        datatypes::SchemaRef,
        record_batch::RecordBatch,
    },
    catalog::Session,
    common::{
        stats::Precision, tree_node::TreeNodeRecursion, DFSchema, DataFusionError,
        Result as DataFusionResult, Statistics,
    },
    execution::context::TaskContext,
    logical_expr::{
        utils::{conjunction, iter_conjunction},
        Expr,
    },
    physical_expr::{
        expressions::Column, EquivalenceProperties, LexOrdering, Partitioning, PhysicalExpr,
        PhysicalSortExpr,
    },
    physical_plan::{
        execution_plan::{apply_expression_roots, Boundedness, EmissionType},
        metrics::{BaselineMetrics, Count, ExecutionPlanMetricsSet, MetricBuilder, MetricsSet},
        statistics::StatisticsArgs,
        stream::{RecordBatchReceiverStreamBuilder, RecordBatchStreamAdapter},
        DisplayAs, DisplayFormatType, ExecutionPlan, PlanProperties, SendableRecordBatchStream,
        SortOrderPushdownResult,
    },
};
use exoware_sdk::{
    keys::Key,
    kv_codec::{decode_stored_row, StoredRow},
    limits::MAX_RANGE_MANY_RANGES,
    ClientError, PrefixedStoreClient, RangeManyRange, RangeManyStream, RangeMode, RangeStream,
    ReadSession, StoreKeyPrefix,
};
use futures::{stream, StreamExt};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    fmt,
    future::{poll_fn, Future},
    num::NonZeroUsize,
    sync::Arc,
};

/// Minimum fetch batch size, in rows, to amortize RPC framing and filter evaluation.
const MIN_FETCH_BATCH_ROWS: NonZeroUsize = NonZeroUsize::new(64).unwrap();

/// A physical predicate evaluated over the table columns it references.
#[derive(Clone)]
pub(crate) struct ScanFilter {
    /// Predicate bound to column positions in `schema`.
    expression: Arc<dyn PhysicalExpr>,
    /// Referenced columns in table order.
    schema: SchemaRef,
    /// Decoding and projection needed to build the predicate's input batch.
    access: ScanAccessPlan,
    /// Whether constraint extraction supports every source filter. Raw scan limits
    /// also require the chosen key to enforce those constraints.
    pub(crate) complete_ranges: bool,
}

impl fmt::Debug for ScanFilter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.expression.fmt(f)
    }
}

impl ScanFilter {
    /// Selects the columns needed to evaluate the filters as physical expressions.
    fn access_plan(model: &TableModel, filters: &[Expr]) -> (Vec<usize>, ScanAccessPlan) {
        let mut refs = HashSet::new();
        for expr in filters {
            expr.add_column_refs(&mut refs);
        }
        let columns = model
            .columns
            .iter()
            .enumerate()
            .filter_map(|(i, c)| refs.iter().any(|r| r.name == c.name).then_some(i))
            .collect::<Vec<_>>();
        let access = ScanAccessPlan::new(model, &Some(columns.clone()), &QueryPredicate::default());
        (columns, access)
    }

    /// Compiles nonempty filters against their selected input columns.
    fn compile(
        state: &dyn Session,
        model: &TableModel,
        filters: &[Expr],
        (columns, access): (Vec<usize>, ScanAccessPlan),
    ) -> DataFusionResult<Option<Self>> {
        let Some(expr) = conjunction(filters.iter().cloned()) else {
            return Ok(None);
        };
        let schema = Arc::new(model.schema.project(&columns)?);
        let expression = state.create_physical_expr(expr, &DFSchema::try_from(schema.clone())?)?;
        Ok(Some(Self {
            expression,
            schema,
            access,
            complete_ranges: filters
                .iter()
                .all(|f| QueryPredicate::supports_filter(f, model)),
        }))
    }

    /// Returns positions of decodable rows whose predicate evaluates to true.
    fn select(
        &self,
        model: &TableModel,
        rows: &[(Vec<CellValue>, StoredRow)],
    ) -> DataFusionResult<Vec<usize>> {
        let mut builder = ProjectedBatchBuilder::from_access_plan(model, &self.access);
        let mut valid = Vec::with_capacity(rows.len());
        for (i, (pk, row)) in rows.iter().enumerate() {
            if builder.append_archived_row(pk, row)? {
                valid.push(i);
            }
        }
        if valid.is_empty() {
            return Ok(valid);
        }
        let batch = builder.finish(&self.schema)?;
        let mask = self
            .expression
            .evaluate(&batch)?
            .into_array(batch.num_rows())?;
        let mask = as_boolean_array(&mask);
        if mask.null_count() == mask.len() {
            return Ok(Vec::new());
        }
        Ok(mask
            .values()
            .set_indices()
            .filter(|&i| mask.is_valid(i))
            .map(|i| valid[i])
            .collect())
    }
}

/// A DataFusion leaf that reads a table through its primary key or a secondary index.
///
/// Construction fixes column access and selects the access path from the filters. Limit and sort
/// pushdown clone the scan and share its cached plan, except that sort pushdown can move a scan
/// that returns every row of the table to a covering index whose key order matches the request.
#[derive(Debug, Clone)]
pub(crate) struct KvScanExec {
    /// Client for the Store namespace containing the table.
    pub(crate) store: PrefixedStoreClient,
    /// Column types, primary-key layout, and row schema for the table.
    model: Arc<TableModel>,
    /// Resolved secondary indexes available to the scan.
    index_specs: Arc<Vec<ResolvedIndexSpec>>,
    /// Extracted filter constraints used to bound reads and check index keys.
    predicate: QueryPredicate,
    /// Maximum matching rows to emit, or `None` for no limit.
    pub(crate) fetch: Option<usize>,
    /// Predicate evaluated on decoded rows, including conditions key ranges cannot enforce.
    filter: Option<ScanFilter>,
    /// Filter conjuncts evaluated from index entries before base-row lookups.
    cover_filter: Option<ScanFilter>,
    /// Column access and index selection, shared by every clone that keeps the access path.
    plan: Arc<ScanPlan>,
    /// Direction required by sort pushdown. `None` defaults to forward traversal
    /// without promising an output ordering.
    direction: Option<RangeMode>,
    /// Output schema, ordering guarantees, and single-partition execution metadata.
    pub(crate) properties: Arc<PlanProperties>,
    /// Runtime metrics shown by `EXPLAIN ANALYZE`, shared by every clone of the scan.
    metrics: ExecutionPlanMetricsSet,
}

/// Column access and index selection fixed when a scan is built.
#[derive(Debug)]
struct ScanPlan {
    /// Output projection and the columns required for decoding and filtering.
    access: ScanAccessPlan,
    /// Selected secondary index and its key ranges, or `None` for primary-key access.
    index: Option<IndexPlan>,
}

impl KvScanExec {
    fn make_properties(
        projected_schema: SchemaRef,
        ordering: Option<LexOrdering>,
    ) -> Arc<PlanProperties> {
        let equivalence_properties = match ordering {
            Some(ordering) => {
                EquivalenceProperties::new_with_orderings(projected_schema, [ordering])
            }
            None => EquivalenceProperties::new(projected_schema),
        };
        Arc::new(PlanProperties::new(
            equivalence_properties,
            Partitioning::UnknownPartitioning(1),
            EmissionType::Incremental,
            Boundedness::Bounded,
        ))
    }

    /// Plans a scan for a projection, pushed-down filters, and an optional output limit.
    pub(crate) fn try_new(
        table: &KvTable,
        state: &dyn Session,
        projection: Option<&Vec<usize>>,
        filters: &[Expr],
        fetch: Option<usize>,
    ) -> DataFusionResult<Self> {
        // Keep the output schema limited to projected columns. The access plan also
        // includes columns needed to check the extracted constraints.
        let model = table.model.clone();
        let predicate = QueryPredicate::from_filters(filters, &model);
        let projected_schema = match projection {
            Some(proj) => Arc::new(model.schema.project(proj)?),
            None => model.schema.clone(),
        };
        let projection = projection.cloned();
        let plan = Arc::new(ScanPlan {
            access: ScanAccessPlan::new(&model, &projection, &predicate),
            index: None,
        });
        let mut scan = Self {
            store: table.store.clone(),
            model,
            index_specs: table.index_specs.clone(),
            predicate,
            fetch,
            filter: None,
            cover_filter: None,
            plan,
            direction: None,
            properties: Self::make_properties(projected_schema, None),
            metrics: ExecutionPlanMetricsSet::new(),
        };

        // Finalize the plan with any columns needed only by row filters.
        scan.set_filters(state, filters)?;
        Ok(scan)
    }

    /// Compiles filters and caches the column access and index choice they require.
    fn set_filters(&mut self, state: &dyn Session, filters: &[Expr]) -> DataFusionResult<()> {
        // Without filters, the constructor's plan already describes a primary-key scan of
        // the projected columns.
        if filters.is_empty() {
            return Ok(());
        }

        // Residual-filter columns determine whether an index covers the scan.
        let filter_access = ScanFilter::access_plan(&self.model, filters);
        let access = self.access_with_filter(&filter_access.1);
        let index_plan = self
            .predicate
            .choose_index_plan(&self.model, &self.index_specs, &access);
        let complete_ranges = filters
            .iter()
            .all(|filter| QueryPredicate::supports_filter(filter, &self.model));
        let mut cover_filter = None;
        let mut row_filter = true;
        if let Some(plan) = &index_plan {
            let spec = &self.index_specs[plan.spec_idx];
            if access.index_covers_required_non_pk(spec) {
                // The entries of a covering index hold every value the scan needs. When its
                // range bounds also enforce every filter, each entry they admit is a result
                // row, so the scan needs no row filter.
                row_filter = !(complete_ranges
                    && access.predicate_fully_enforced_by_index_key(&self.model, spec));
            } else {
                // Evaluate available conjuncts before fetching missing base-table values.
                let available = filters
                    .iter()
                    .flat_map(iter_conjunction)
                    .filter(|expr| {
                        expr.column_refs().iter().all(|col| {
                            self.model.columns_by_name.get(&col.name).is_some_and(|&i| {
                                self.model.pk_position(i).is_some() || spec.value_column_mask[i]
                            })
                        })
                    })
                    .cloned()
                    .collect::<Vec<_>>();
                cover_filter = ScanFilter::compile(
                    state,
                    &self.model,
                    &available,
                    ScanFilter::access_plan(&self.model, &available),
                )?;
            }
        } else if complete_ranges
            && (access.predicate_fully_enforced_by_primary_key(&self.model)
                || (access.predicate_fully_enforced_by_primary_key_points()
                    && self.predicate.primary_key_points(&self.model)?.is_some()))
        {
            // The primary-key ranges or points the scan reads enforce every filter, so the scan
            // needs no row filter and only the projected and constrained columns. Column
            // requirements only rank candidate indexes, so the narrower column set cannot make
            // one eligible.
            return Ok(());
        }

        // A scan that checks rows keeps the complete row filter even when some conjuncts can
        // run on the index. Cache the plan with all columns that filter requires.
        if row_filter {
            self.filter = ScanFilter::compile(state, &self.model, filters, filter_access)?;
        }
        self.cover_filter = cover_filter;
        self.plan = Arc::new(ScanPlan {
            access,
            index: index_plan,
        });
        Ok(())
    }

    /// Extends required-column masks with the physical filter's input columns.
    fn access_with_filter(&self, filter_access: &ScanAccessPlan) -> ScanAccessPlan {
        let mut access = self.plan.access.clone();
        for (required, filter_required) in access
            .required_pk_mask
            .iter_mut()
            .zip(&filter_access.required_pk_mask)
        {
            *required |= filter_required;
        }
        for (required, filter_required) in access
            .required_non_pk_columns
            .iter_mut()
            .zip(&filter_access.required_non_pk_columns)
        {
            *required |= filter_required;
        }
        access
    }

    pub(crate) fn scan_direction(&self) -> RangeMode {
        self.direction.unwrap_or(RangeMode::Forward)
    }

    /// Finds a scan direction that satisfies the requested ordering on the key of `index`, or
    /// on the primary key when `index` is `None`.
    fn key_order_direction(
        &self,
        index: Option<&ResolvedIndexSpec>,
        order: &LexOrdering,
    ) -> Option<RangeMode> {
        if self.predicate.contradiction {
            return None;
        }
        let (key_columns, constant_prefix_len) = if let Some(spec) = index {
            if spec.layout != IndexLayout::Lexicographic {
                return None;
            }

            // Require non-null columns with encodings that preserve SQL value order.
            let columns = spec
                .key_columns
                .iter()
                .chain(&self.model.primary_key_indices)
                .copied()
                .collect::<Vec<_>>();
            if columns.iter().any(|&i| {
                let c = self.model.column(i);
                c.nullable
                    || !matches!(
                        c.kind,
                        ColumnKind::Int64
                            | ColumnKind::UInt64
                            | ColumnKind::Float64
                            | ColumnKind::Utf8
                            | ColumnKind::FixedSizeBinary(_)
                            | ColumnKind::Boolean
                            | ColumnKind::Date32
                            | ColumnKind::Date64
                            | ColumnKind::Timestamp
                            | ColumnKind::Decimal128
                            | ColumnKind::Decimal256
                    )
            }) {
                return None;
            }

            // Skip leading columns fixed to one value. An IN constraint can span
            // several values, so it does not establish a constant prefix.
            let constant_prefix_len = columns
                .iter()
                .take_while(|&&i| {
                    self.predicate.constraints.get(&i).is_some_and(|c| {
                        !matches!(
                            c,
                            PredicateConstraint::StringIn(_)
                                | PredicateConstraint::IntIn(_)
                                | PredicateConstraint::UInt64In(_)
                                | PredicateConstraint::FixedSizeBinaryIn(_)
                        ) && QueryPredicate::constraint_is_point(self.model.column(i).kind, c)
                    })
                })
                .count();
            (columns, constant_prefix_len)
        } else {
            (
                self.model.primary_key_indices.clone(),
                self.primary_key_point_prefix_len(),
            )
        };

        // Skip fixed columns and require the remaining requested sort keys to
        // follow the stored key order in one consistent direction.
        let (constant_columns, ordered_columns) = key_columns.split_at(constant_prefix_len);
        let mut ordered_columns = ordered_columns.iter();
        let mut direction = None;

        for sort_expr in order {
            let column = sort_expr.expr.downcast_ref::<Column>()?;
            let actual_col_idx = match self.plan.access.projection_sources.get(column.index())? {
                ProjectionSource::Pk { col_idx, .. } | ProjectionSource::NonPk { col_idx, .. } => {
                    *col_idx
                }
            };
            if constant_columns.contains(&actual_col_idx) {
                continue;
            }
            let requested_direction = if sort_expr.options.descending {
                RangeMode::Reverse
            } else {
                RangeMode::Forward
            };
            if ordered_columns.next() != Some(&actual_col_idx)
                || direction.is_some_and(|current| current != requested_direction)
            {
                return None;
            }
            direction = Some(requested_direction);
        }

        Some(direction.unwrap_or(self.scan_direction()))
    }

    /// Counts leading primary-key columns fixed to one value by the scanned ranges.
    /// These columns place no restriction on the scan direction needed for ordering.
    fn primary_key_point_prefix_len(&self) -> usize {
        let mut prefix_encoded_width = 0usize;

        for (position, (&col_idx, &kind)) in self
            .model
            .primary_key_indices
            .iter()
            .zip(self.model.primary_key_kinds.iter())
            .enumerate()
        {
            let Some(constraint) = self.predicate.constraints.get(&col_idx) else {
                return position;
            };
            match primary_key_range_constraint_for_prefix(
                self.model.max_payload_len(),
                prefix_encoded_width,
                kind,
                constraint,
            ) {
                PrimaryKeyRangeConstraint::Point(point) => {
                    prefix_encoded_width += point.encoded_width;
                }
                PrimaryKeyRangeConstraint::Terminal(_) | PrimaryKeyRangeConstraint::NotEnforced => {
                    return position;
                }
            }
        }

        self.model.primary_key_indices.len()
    }

    /// Plans a full scan of a covering index whose key order satisfies the requested ordering.
    ///
    /// Only a scan that returns every row of the table may move to an index. Key constraints
    /// and filters are planned against the access path the scan already has, and a fetch has
    /// already chosen rows in the order of that path.
    fn index_plan_for_order(&self, order: &LexOrdering) -> Option<(Arc<ScanPlan>, RangeMode)> {
        if self.fetch.is_some() || self.filter.is_some() || !self.predicate.constraints.is_empty() {
            return None;
        }
        self.index_specs
            .iter()
            .enumerate()
            .filter(|(_, spec)| self.plan.access.index_covers_required_non_pk(spec))
            .find_map(|(spec_idx, spec)| {
                let direction = self.key_order_direction(Some(spec), order)?;
                let (start, end) = spec.prefix.bounds();
                let plan = ScanPlan {
                    access: self.plan.access.clone(),
                    index: Some(IndexPlan {
                        spec_idx,
                        ranges: vec![KeyRange { start, end }],
                        constrained_prefix_len: 0,
                        constrained_column_count: 0,
                    }),
                };
                Some((Arc::new(plan), direction))
            })
    }

    /// The Store response surface that EXPLAIN reports for the scan. It is RangeMany when
    /// [`stream_kv_scan`] reads several primary-key or covering-index ranges with one request, and
    /// a streamed range for every other scan.
    fn query_stats(&self, diag: &AccessPathDiagnostics) -> QueryStatsExplainSurface {
        // A lookup through a non-covering index reads one range at a time, and an index whose
        // key predicate is impossible reads nothing.
        let ranged = self.plan.index.as_ref().is_none_or(|index| {
            let spec = &self.index_specs[index.spec_idx];
            let access = &self.plan.access;
            access.index_covers_required_non_pk(spec)
                && !access
                    .compile_index_predicate_plan(&self.model, spec)
                    .is_impossible()
        });

        // A scan with no limit and no promised order also reads several ranges with one request, so
        // `ranges_per_request` decides for every scan.
        let limit = self.fetch.unwrap_or(usize::MAX);
        if diag.mode != PRIMARY_KEY_POINTS_MODE
            && ranged
            && ranges_per_request(diag.range_count, limit) > 1
        {
            QueryStatsExplainSurface::RangeMany
        } else {
            QueryStatsExplainSurface::StreamedRange
        }
    }

    pub(crate) fn plan_diagnostics(&self) -> DataFusionResult<AccessPathDiagnostics> {
        build_scan_access_path_diagnostics(
            &self.model,
            &self.index_specs,
            &self.predicate,
            &self.plan.access,
            self.plan.index.as_ref(),
            self.filter.as_ref(),
        )
    }
}

impl DisplayAs for KvScanExec {
    fn fmt_as(&self, t: DisplayFormatType, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let diagnostics = self.plan_diagnostics();
        let query_stats =
            |diag: &AccessPathDiagnostics| format_query_stats_explain(self.query_stats(diag));

        // The tree format reads one `key=value` pair per line, so each value is escaped to stay
        // on its line. The pairs repeat the facts of the one-line format and omit an absent fetch
        // or direction. DataFusion wraps long values and cuts a long node, so only the one-line
        // format is complete.
        if t == DisplayFormatType::TreeRender {
            let mut pair = |name: &str, value: &dyn fmt::Display| {
                writeln!(f, "{name}={}", escape_tree_value(&value.to_string()))
            };
            if let Some(fetch) = self.fetch {
                pair("fetch", &fetch)?;
            }
            if let Some(direction) = self.direction {
                pair("direction", &format_args!("{direction:?}"))?;
            }
            return match diagnostics {
                Ok(diag) => {
                    for (name, value) in access_path_fields(&diag) {
                        pair(name, &value)?;
                    }
                    pair("query_stats", &query_stats(&diag))
                }
                Err(err) => pair("diagnostics_error", &err),
            };
        }
        match diagnostics {
            Ok(diag) => write!(
                f,
                "KvScanExec: fetch={:?}, direction={:?}, {}, query_stats={}",
                self.fetch,
                self.direction,
                format_access_path_diagnostics(&diag),
                query_stats(&diag)
            ),
            Err(err) => write!(
                f,
                "KvScanExec: fetch={:?}, direction={:?}, diagnostics_error={err}",
                self.fetch, self.direction
            ),
        }
    }
}

impl ExecutionPlan for KvScanExec {
    fn name(&self) -> &str {
        "KvScanExec"
    }

    fn properties(&self) -> &Arc<PlanProperties> {
        &self.properties
    }

    fn children(&self) -> Vec<&Arc<dyn ExecutionPlan>> {
        vec![]
    }

    fn apply_expressions(
        &self,
        f: &mut dyn FnMut(&Arc<dyn PhysicalExpr>) -> DataFusionResult<TreeNodeRecursion>,
    ) -> DataFusionResult<TreeNodeRecursion> {
        apply_expression_roots(
            self.filter
                .iter()
                .chain(self.cover_filter.iter())
                .map(|filter| &filter.expression),
            f,
        )
    }

    fn with_new_children(
        self: Arc<Self>,
        children: Vec<Arc<dyn ExecutionPlan>>,
    ) -> DataFusionResult<Arc<dyn ExecutionPlan>> {
        if !children.is_empty() {
            return Err(DataFusionError::Internal(
                "KvScanExec has no children".to_string(),
            ));
        }
        Ok(self)
    }

    fn execute(
        &self,
        partition: usize,
        context: Arc<TaskContext>,
    ) -> DataFusionResult<SendableRecordBatchStream> {
        if partition != 0 {
            return Err(DataFusionError::Internal(format!(
                "KvScanExec only supports 1 partition, got {partition}"
            )));
        }

        // The stream task owns its read session and cloned plan so it can keep
        // reading after this method returns.
        let mut builder = RecordBatchReceiverStreamBuilder::new(self.schema(), 2);
        let tx = builder.tx();
        let session = read_session(context.session_config(), &self.store)?;
        let key_prefix = self.store.key_prefix().clone();
        let model = self.model.clone();
        let index_specs = self.index_specs.clone();
        let predicate = self.predicate.clone();
        let fetch = self.fetch;
        let direction = self.direction;
        let projected_schema = self.schema();
        let plan = self.plan.clone();
        let filter = self.filter.clone();
        let cover_filter = self.cover_filter.clone();

        // Metrics follow DataFusion's definitions. Output is counted as the consumer receives
        // it. Compute time is the time the scan task spends being polled, so waiting on the
        // Store or on the consumer is not compute.
        let baseline = BaselineMetrics::new(&self.metrics, partition);
        let elapsed_compute = baseline.elapsed_compute().clone();
        let store_requests = MetricBuilder::new(&self.metrics).counter("store_requests", partition);

        let mut scan = Box::pin(async move {
            let ctx = ScanCtx {
                session: &session,
                key_prefix: &key_prefix,
                model: &model,
                predicate: &predicate,
                projected_schema: &projected_schema,
                access_plan: &plan.access,
                filter: filter.as_ref(),
                cover_filter: cover_filter.as_ref(),
                store_requests: &store_requests,
            };
            if let Err(e) = stream_kv_scan(
                &tx,
                &ctx,
                &index_specs,
                plan.index.as_ref(),
                fetch,
                direction,
            )
            .await
            {
                let _ = tx.send(Err(e)).await;
            }
            Ok(())
        });
        builder.spawn(poll_fn(move |cx| {
            let _timer = elapsed_compute.timer();
            scan.as_mut().poll(cx)
        }));

        let mut batches = builder.build();
        Ok(Box::pin(RecordBatchStreamAdapter::new(
            self.schema(),
            stream::poll_fn(move |cx| baseline.record_poll(batches.poll_next_unpin(cx))),
        )))
    }

    fn metrics(&self) -> Option<MetricsSet> {
        Some(self.metrics.clone_inner())
    }

    fn with_fetch(&self, limit: Option<usize>) -> Option<Arc<dyn ExecutionPlan>> {
        let fetch = match (self.fetch, limit) {
            (Some(existing), Some(limit)) => Some(existing.min(limit)),
            (None, Some(limit)) => Some(limit),
            (_, None) => None,
        };
        Some(Arc::new(Self {
            fetch,
            ..self.clone()
        }))
    }

    fn fetch(&self) -> Option<usize> {
        self.fetch
    }

    /// Reports the most rows the scan can return when a contradiction, its point keys, or its fetch
    /// bound them.
    ///
    /// The bound is inexact and every other statistic stays absent. DataFusion answers aggregates
    /// from exact statistics without reading rows, and these bounds only say how many rows there
    /// can be.
    fn statistics_from_inputs(
        &self,
        _input_stats: &[Arc<Statistics>],
        _args: &StatisticsArgs,
    ) -> DataFusionResult<Arc<Statistics>> {
        let points = if self.predicate.contradiction {
            Some(0)
        } else {
            self.predicate
                .primary_key_points(&self.model)?
                .map(|keys| keys.len())
        };
        let mut statistics = Statistics::new_unknown(&self.schema());
        if let Some(bound) = [points, self.fetch].into_iter().flatten().min() {
            statistics.num_rows = Precision::Inexact(bound);
        }
        Ok(Arc::new(statistics))
    }

    fn try_pushdown_sort(
        &self,
        order: &[PhysicalSortExpr],
    ) -> DataFusionResult<SortOrderPushdownResult<Arc<dyn ExecutionPlan>>> {
        let Some(expressions) = LexOrdering::new(order.iter().cloned()) else {
            return Ok(SortOrderPushdownResult::Unsupported);
        };
        if self
            .properties
            .equivalence_properties()
            .ordering_satisfy(expressions.clone())?
        {
            return Ok(SortOrderPushdownResult::Exact {
                inner: Arc::new(self.clone()),
            });
        }

        // The access path the scan already has serves the order when its key allows. Otherwise
        // a scan that returns every row of the table can read a covering index that holds the
        // order.
        let chosen = self
            .plan
            .index
            .as_ref()
            .map(|plan| &self.index_specs[plan.spec_idx]);

        // A lookup accepts an order only when one range enforces the whole predicate. DataFusion
        // adds the sort's limit after this call, and under a residual predicate that limit would
        // turn full lookup batches into many small ones. Several ranges are always read in
        // ascending order. An existing limit has already chosen which rows to return.
        if let (Some(index), Some(spec)) = (&self.plan.index, chosen) {
            if !self.plan.access.index_covers_required_non_pk(spec)
                && (self.fetch.is_some()
                    || index.ranges.len() != 1
                    || !exact_index_range(
                        &self.model,
                        &self.plan.access,
                        spec,
                        self.filter.as_ref(),
                    ))
            {
                return Ok(SortOrderPushdownResult::Unsupported);
            }
        }
        let Some((plan, direction)) = self
            .key_order_direction(chosen, &expressions)
            .map(|direction| (self.plan.clone(), direction))
            .or_else(|| self.index_plan_for_order(&expressions))
        else {
            return Ok(SortOrderPushdownResult::Unsupported);
        };
        // Reversing under a fetch would change which rows the limit selects.
        if self.fetch.is_some() && self.direction.is_some_and(|current| direction != current) {
            return Ok(SortOrderPushdownResult::Unsupported);
        }
        Ok(SortOrderPushdownResult::Exact {
            inner: Arc::new(Self {
                plan,
                direction: Some(direction),
                properties: Self::make_properties(self.schema(), Some(expressions)),
                ..self.clone()
            }),
        })
    }
}

/// Whether the ranges read from an index admit only entries the whole predicate accepts.
fn exact_index_range(
    model: &TableModel,
    access: &ScanAccessPlan,
    spec: &ResolvedIndexSpec,
    filter: Option<&ScanFilter>,
) -> bool {
    filter.is_none_or(|filter| filter.complete_ranges)
        && access.predicate_fully_enforced_by_index_key(model, spec)
}

/// Borrowed inputs shared by the streaming paths for one scan execution.
pub(crate) struct ScanCtx<'a> {
    /// Read session used by every Store request in the execution.
    pub(crate) session: &'a ReadSession,
    /// Store namespace used to bound and advance logical scan keys.
    key_prefix: &'a StoreKeyPrefix,
    /// Column types and key layout used to decode stored rows.
    pub(crate) model: &'a TableModel,
    /// Extracted constraints for primary-key points and ranges.
    pub(crate) predicate: &'a QueryPredicate,
    /// Arrow schema of each emitted record batch.
    pub(crate) projected_schema: &'a SchemaRef,
    /// Required key and value columns, and their positions in the output.
    pub(crate) access_plan: &'a ScanAccessPlan,
    /// Predicate applied to decoded rows before they enter output batches.
    filter: Option<&'a ScanFilter>,
    /// Predicate applied to index entries before base-row lookups.
    cover_filter: Option<&'a ScanFilter>,
    /// Counts each Store read the scan starts, whether a lookup, a range read or one read of
    /// several ranges. A retry that the SDK makes inside one read is not counted.
    store_requests: &'a Count,
}

impl ScanCtx<'_> {
    fn decode_row(
        &self,
        key: &Key,
        value: &[u8],
    ) -> DataFusionResult<Option<(Vec<CellValue>, StoredRow)>> {
        let Some(pk) = decode_primary_key_selected(
            self.model.table_prefix,
            key,
            self.model,
            &self.access_plan.required_pk_mask,
        ) else {
            return Ok(None);
        };
        self.decode_value(pk, value, false)
    }

    fn decode_value(
        &self,
        pk: Vec<CellValue>,
        value: &[u8],
        covering: bool,
    ) -> DataFusionResult<Option<(Vec<CellValue>, StoredRow)>> {
        let row = match decode_stored_row(value) {
            Ok(row) => row,
            Err(error) if covering => {
                return Err(DataFusionError::Execution(format!(
                    "invalid covering index payload: {error}"
                )))
            }
            Err(_) => return Ok(None),
        };
        Ok((row.values.len() == self.model.columns.len()).then_some((pk, row)))
    }

    fn append_rows(
        &self,
        rows: &[(Vec<CellValue>, StoredRow)],
        output: &mut ProjectedBatchBuilder<'_>,
        remaining: &mut usize,
    ) -> DataFusionResult<()> {
        if let Some(filter) = self.filter {
            for i in filter.select(self.model, rows)? {
                if *remaining == 0 {
                    break;
                }
                if output.append_archived_row(&rows[i].0, &rows[i].1)? {
                    *remaining -= 1;
                }
            }
        } else {
            for (pk, row) in rows {
                if *remaining == 0 {
                    break;
                }
                if output.append_archived_row(pk, row)? {
                    *remaining -= 1;
                }
            }
        }
        Ok(())
    }
}

/// Sends a nonempty batch and resets its builder. Returns false if the receiver closed.
pub(crate) async fn flush_projected_batch<'a>(
    tx: &tokio::sync::mpsc::Sender<DataFusionResult<RecordBatch>>,
    ctx: &ScanCtx<'a>,
    batch_builder: &mut ProjectedBatchBuilder<'a>,
) -> DataFusionResult<bool> {
    let batch_size = batch_builder.row_count();
    if batch_size == 0 {
        return Ok(true);
    }
    let ready = std::mem::replace(
        batch_builder,
        ProjectedBatchBuilder::from_access_plan(ctx.model, ctx.access_plan),
    );
    let batch = ready.finish(ctx.projected_schema)?;
    Ok(tx.send(Ok(batch)).await.is_ok())
}

/// Whether a scan over several primary-key or covering-index ranges reads them together. A
/// scan with no row limit and no promised order reads all of its ranges and may emit their
/// rows in any order.
const fn reads_ranges_together(limit: Option<usize>, direction: Option<RangeMode>) -> bool {
    limit.is_none() && direction.is_none()
}

/// Most ranges one request reads for a scan that stops at a row limit or promises an order. It
/// matches the cursors a server pulls at once by default, so such a server pulls every range of one
/// request together.
const RANGES_PER_REQUEST: usize = 64;

/// Most key and value bytes of entries read ahead that a scan holds at once. It matches the byte
/// target of one response frame, so a scan holds about one frame beside the frame it is reading.
const READ_AHEAD_BYTES: usize = 16 * 1024 * 1024;

/// The most primary-key or covering-index ranges one request reads for a scan over `ranges`
/// ranges that stops at `limit` rows or promises an order. Such a scan never reads more
/// ranges at once than rows it needs, so a scan for one row reads one range at a time.
const fn ranges_per_request(ranges: usize, limit: usize) -> usize {
    let needed = if ranges < limit { ranges } else { limit };
    if needed < RANGES_PER_REQUEST {
        needed
    } else {
        RANGES_PER_REQUEST
    }
}

/// Streams matching rows through point reads, a secondary index, or primary-key ranges.
pub(crate) async fn stream_kv_scan(
    tx: &tokio::sync::mpsc::Sender<DataFusionResult<RecordBatch>>,
    ctx: &ScanCtx<'_>,
    index_specs: &[ResolvedIndexSpec],
    index_plan: Option<&IndexPlan>,
    limit: Option<usize>,
    direction: Option<RangeMode>,
) -> DataFusionResult<()> {
    // A contradiction or a zero limit yields no rows. Otherwise output batches flush at
    // the smaller of the limit and `BATCH_FLUSH_ROWS`.
    if ctx.predicate.contradiction {
        return Ok(());
    }
    let Some(flush_threshold) =
        NonZeroUsize::new(limit.unwrap_or(BATCH_FLUSH_ROWS).min(BATCH_FLUSH_ROWS))
    else {
        return Ok(());
    };
    let target_rows = limit.unwrap_or(usize::MAX);
    let together = reads_ranges_together(limit, direction);
    let direction = direction.unwrap_or(RangeMode::Forward);

    // Complete primary-key constraints permit direct reads. Keep their sorted
    // order aligned with the requested traversal direction.
    if let Some(mut keys) = ctx.predicate.primary_key_points(ctx.model)? {
        if direction == RangeMode::Reverse {
            keys.reverse();
        }
        return stream_point_scan(tx, ctx, &keys, flush_threshold, target_rows).await;
    }

    // A covering index supplies the required values directly. Other index
    // scans use its entries to fetch base rows.
    if let Some(plan) = index_plan {
        if plan.ranges.is_empty() {
            return Ok(());
        }
        if ctx
            .access_plan
            .index_covers_required_non_pk(&index_specs[plan.spec_idx])
        {
            return stream_range_scan(
                tx,
                ctx,
                &plan.ranges,
                Some(&index_specs[plan.spec_idx]),
                flush_threshold,
                target_rows,
                (!together).then_some(direction),
            )
            .await;
        }
        return stream_index_lookup_scan(
            tx,
            ctx,
            index_specs,
            plan,
            flush_threshold,
            target_rows,
            direction,
        )
        .await;
    }

    // Primary-key ranges handle scans without point keys or a selected secondary index.
    let ranges = ctx.predicate.primary_key_ranges(ctx.model)?;
    stream_range_scan(
        tx,
        ctx,
        &ranges,
        None,
        flush_threshold,
        target_rows,
        (!together).then_some(direction),
    )
    .await
}

/// Fetches decodable base rows in request order, regardless of response order.
async fn get_rows(
    ctx: &ScanCtx<'_>,
    keys: &[Key],
) -> DataFusionResult<Vec<(Vec<CellValue>, StoredRow)>> {
    let refs = keys.iter().collect::<Vec<_>>();
    ctx.store_requests.add(1);
    let mut stream = ctx
        .session
        .get_many(
            &refs,
            NonZeroUsize::new(keys.len()).expect("get_rows needs a key"),
        )
        .await
        .map_err(|e| DataFusionError::External(Box::new(e)))?;
    let mut values = HashMap::with_capacity(keys.len());
    while let Some(chunk) = stream
        .next_chunk()
        .await
        .map_err(|e| DataFusionError::External(Box::new(e)))?
    {
        values.extend(chunk.entries);
    }
    let mut rows = Vec::with_capacity(keys.len());
    for key in keys {
        if let Some(value) = values.remove(key).flatten() {
            if let Some(row) = ctx.decode_row(key, &value)? {
                rows.push(row);
            }
        }
    }
    Ok(rows)
}

/// Streams primary-key points in batches sized to the output flush threshold. Filters that
/// the keys cannot enforce raise the batch to at least `MIN_FETCH_BATCH_ROWS`. So does a
/// lookup that leaves the limit unmet, because a key without a row shows that the keys left
/// may not each yield one.
async fn stream_point_scan(
    tx: &tokio::sync::mpsc::Sender<DataFusionResult<RecordBatch>>,
    ctx: &ScanCtx<'_>,
    keys: &[Key],
    flush_threshold: NonZeroUsize,
    target_rows: usize,
) -> DataFusionResult<()> {
    let mut remaining = target_rows;
    let mut output = ProjectedBatchBuilder::from_access_plan(ctx.model, ctx.access_plan);
    let exact = ctx.filter.is_none_or(|filter| filter.complete_ranges)
        && ctx
            .access_plan
            .predicate_fully_enforced_by_primary_key_points();
    let mut lookup_batch = if exact {
        flush_threshold
    } else {
        flush_threshold.max(MIN_FETCH_BATCH_ROWS)
    };
    let mut keys = keys;
    while !keys.is_empty() {
        let (lookup, rest) = keys.split_at(lookup_batch.get().min(keys.len()));
        keys = rest;
        let rows = get_rows(ctx, lookup).await?;

        ctx.append_rows(&rows, &mut output, &mut remaining)?;
        if output.row_count() >= flush_threshold.get()
            && !flush_projected_batch(tx, ctx, &mut output).await?
        {
            return Ok(());
        }
        if remaining == 0 {
            break;
        }
        lookup_batch = lookup_batch.max(MIN_FETCH_BATCH_ROWS);
    }
    let _ = flush_projected_batch(tx, ctx, &mut output).await?;
    Ok(())
}

/// Filters secondary-index entries before fetching and filtering their base rows.
///
/// While the index key ranges are proven to enforce the whole predicate, every entry should yield
/// one output row, so each range request asks only for the `n` entries the limit still needs. A
/// request that returns all `n` and leaves the limit unmet shows that an entry yielded no row, and
/// the rest of the scan stops sizing its requests:
///
/// ```text
///   sized     Range(limit n) ------------------------> GetMany(<= n keys) -----> rows
///     |
///     | all n entries returned and the limit still unmet
///     v
///   unsized   Range(no limit) after the last entry --> GetMany(full batches) --> rows
/// ```
///
/// A range that runs out before `n` entries keeps the sizing. Unsized requests skip entries that
/// yield no row a batch at a time and not with one request each.
pub(crate) async fn stream_index_lookup_scan(
    tx: &tokio::sync::mpsc::Sender<DataFusionResult<RecordBatch>>,
    ctx: &ScanCtx<'_>,
    index_specs: &[ResolvedIndexSpec],
    plan: &IndexPlan,
    flush_threshold: NonZeroUsize,
    target_rows: usize,
    direction: RangeMode,
) -> DataFusionResult<()> {
    let spec = &index_specs[plan.spec_idx];
    let key_predicate_plan = ctx
        .access_plan
        .compile_index_predicate_plan(ctx.model, spec);
    if key_predicate_plan.is_impossible() {
        return Ok(());
    }
    let mut exact = exact_index_range(ctx.model, ctx.access_plan, spec, ctx.filter);
    let mut remaining = target_rows;
    let mut batch_builder = ProjectedBatchBuilder::from_access_plan(ctx.model, ctx.access_plan);
    let fetch_batch = flush_threshold.max(MIN_FETCH_BATCH_ROWS);

    'ranges: for range in &plan.ranges {
        let mut range = range.clone();
        loop {
            let raw_limit = if exact && u32::try_from(remaining).is_ok() {
                remaining
            } else {
                usize::MAX
            };
            let mut stream =
                range_stream_with_direction(ctx, &range, raw_limit, fetch_batch, direction).await?;
            let mut scanned = 0;
            let mut last_key = None;
            while let Some(chunk) = stream
                .next_chunk()
                .await
                .map_err(|e| DataFusionError::External(Box::new(e)))?
            {
                scanned += chunk.rows.len();
                if let Some((key, _)) = chunk.rows.last() {
                    last_key = Some(key.clone());
                }
                let mut pk_batch: Vec<Key> = Vec::new();
                let mut cover_rows = Vec::new();
                let cover_filter = ctx.cover_filter;
                for (key, index_value) in &chunk.rows {
                    if !key_predicate_plan.matches_key(key) {
                        continue;
                    }
                    let required_pk =
                        cover_filter.map_or(&[][..], |filter| &filter.access.required_pk_mask);
                    let Some(decoded) = decode_secondary_index_key_with_masks(
                        ctx.model.table_prefix,
                        spec,
                        ctx.model,
                        key,
                        Some(&[]),
                        Some(required_pk),
                    ) else {
                        continue;
                    };
                    if cover_filter.is_some() {
                        let Some(row) =
                            ctx.decode_value(decoded.primary_key_values, index_value, true)?
                        else {
                            continue;
                        };
                        cover_rows.push(row);
                    }
                    pk_batch.push(decoded.primary_key);
                }

                if let Some(filter) = cover_filter {
                    pk_batch = filter
                        .select(ctx.model, &cover_rows)?
                        .into_iter()
                        .map(|i| pk_batch[i].clone())
                        .collect();
                }
                if !pk_batch.is_empty() {
                    let rows = get_rows(ctx, &pk_batch).await?;

                    ctx.append_rows(&rows, &mut batch_builder, &mut remaining)?;
                    if remaining == 0 {
                        break 'ranges;
                    }
                    if batch_builder.row_count() >= flush_threshold.get()
                        && !flush_projected_batch(tx, ctx, &mut batch_builder).await?
                    {
                        return Ok(());
                    }
                }
            }
            if scanned < raw_limit {
                break;
            }

            // The request returned every entry the limit needed, yet the limit is not met. Some
            // entry yielded no row, so the rest of the range is read without sizing by demand.
            exact = false;
            let Some(last_key) = last_key else { break };
            let Some(rest) = rest_of_range(ctx, range, &last_key, direction)? else {
                break;
            };
            if rest.start > rest.end {
                break;
            }
            range = rest;
        }
    }
    let _ = flush_projected_batch(tx, ctx, &mut batch_builder).await?;
    Ok(())
}

/// Streams primary-key or covering-index ranges up to the matching-row limit. Pass no direction
/// only for a scan with no limit and no promised order. When such a scan has several ranges,
/// [`stream_ranges_together`] reads them.
///
/// With a direction, rows are emitted one range after another in that direction. Each request reads
/// the range being emitted as far as the limit allows and reads ahead up to `q` entries from each
/// of the next ranges, where `q` is one output batch divided by the most ranges one request reads.
/// A range read ahead that returned fewer entries than asked for, all of them held, needs no
/// request of its own.
///
/// ```text
///   ranges in order   r0     r1      r2      r3
///   request 1         all    <= q    <= q    <= q    emit r0 as it arrives, hold the rest
///   emit              r1 and the held part of r2
///   request 2                        rest of r2      r2 returned q entries, so it may have more
///   emit              r3 from memory
/// ```
///
/// At most one output batch of read-ahead entries is held at once, and a request reads ahead only
/// while the range being emitted plus the ranges held are fewer than the rows still needed, so a
/// scan for one row reads ahead nothing. When the key ranges enforce the whole predicate, no range
/// read ahead is asked for more entries than the scan still needs.
///
/// The entries held also stay within [`READ_AHEAD_BYTES`]. Entries a request returns past that
/// are dropped, and their range is read on from the last entry held when its turn comes.
async fn stream_range_scan(
    tx: &tokio::sync::mpsc::Sender<DataFusionResult<RecordBatch>>,
    ctx: &ScanCtx<'_>,
    ranges: &[KeyRange],
    index: Option<&ResolvedIndexSpec>,
    flush_threshold: NonZeroUsize,
    target_rows: usize,
    direction: Option<RangeMode>,
) -> DataFusionResult<()> {
    let key_predicate = index.map(|spec| {
        ctx.access_plan
            .compile_index_predicate_plan(ctx.model, spec)
    });
    if key_predicate
        .as_ref()
        .is_some_and(IndexPredicatePlan::is_impossible)
    {
        return Ok(());
    }
    let exact = ctx.filter.is_none_or(|filter| filter.complete_ranges)
        && index.map_or_else(
            || {
                ctx.access_plan
                    .predicate_fully_enforced_by_primary_key(ctx.model)
            },
            |spec| {
                ctx.access_plan
                    .predicate_fully_enforced_by_index_key(ctx.model, spec)
            },
        );
    if direction.is_none() && ranges.len() > 1 {
        let key_predicate = key_predicate.as_ref();
        return stream_ranges_together(tx, ctx, ranges, index, key_predicate, flush_threshold)
            .await;
    }
    let direction = direction.unwrap_or(RangeMode::Forward);
    let external = |error| DataFusionError::External(Box::new(error));
    let batch_size = flush_threshold.max(MIN_FETCH_BATCH_ROWS);
    let window = ranges_per_request(ranges.len(), target_rows);

    // The ranges read ahead share one output batch of entries, at least 32 entries each. A share of
    // one would leave a range that holds one entry looking full, so it would need a request of its
    // own.
    let quota = (BATCH_FLUSH_ROWS / window.max(1)).max(1);
    let mut remaining = target_rows;
    let mut output = ProjectedBatchBuilder::from_access_plan(ctx.model, ctx.access_plan);
    let mut unread = ordered_ranges(ranges, direction).filter(|range| range.start <= range.end);
    let mut ahead = VecDeque::<ReadAhead>::new();
    let mut ahead_bytes = 0;
    loop {
        // The next range in order was read ahead or is still unread.
        let mut range = if let Some(read) = ahead.pop_front() {
            ahead_bytes -= entry_bytes(&read.entries);

            // Decode and filter the held entries in steps. A step takes at most as many entries as
            // rows still needed when the ranges enforce the whole predicate, and at most one fetch
            // batch otherwise. The scan stops at the step that meets the limit and evaluates no
            // entry after it.
            let mut held = read.entries.as_slice();
            while remaining > 0 && !held.is_empty() {
                let step = if exact { remaining } else { batch_size.get() };
                let (entries, rest) = held.split_at(step.min(held.len()));
                held = rest;
                append_range_rows(
                    ctx,
                    index,
                    key_predicate.as_ref(),
                    entries,
                    &mut output,
                    &mut remaining,
                )?;
                if output.row_count() >= flush_threshold.get()
                    && !flush_projected_batch(tx, ctx, &mut output).await?
                {
                    return Ok(());
                }
            }
            if remaining == 0 {
                break;
            }

            // Fewer entries than asked for, all of them held, means the range has no more.
            if !read.full() {
                continue;
            }
            match read.entries.last() {
                // The byte budget left no entry of the range, so it is read from its start.
                None => read.range,
                Some((last_key, _)) => {
                    let Some(rest) = rest_of_range(ctx, read.range, last_key, direction)? else {
                        continue;
                    };
                    rest
                }
            }
        } else if let Some(range) = unread.next() {
            range.clone()
        } else {
            break;
        };

        loop {
            if remaining == 0 || range.start > range.end {
                break;
            }
            let raw_limit = if exact {
                remaining.min(u32::MAX as usize)
            } else {
                usize::MAX
            };

            // Read ahead the ranges after this one, as far as the window and the rows still
            // needed allow.
            let room = window.min(remaining).saturating_sub(1 + ahead.len());
            let held = ahead.len();
            ahead.extend(unread.by_ref().take(room).map(|range| ReadAhead {
                range: range.clone(),
                limit: quota.min(raw_limit),
                entries: Vec::new(),
                cut: false,
            }));
            let mut frames = if ahead.len() == held {
                let stream =
                    range_stream_with_direction(ctx, &range, raw_limit, batch_size, direction);
                RangeFrames::One(stream.await?)
            } else {
                let request = std::iter::once((&range, raw_limit))
                    .chain(
                        ahead
                            .iter()
                            .skip(held)
                            .map(|read| (&read.range, read.limit)),
                    )
                    .map(|(range, limit)| RangeManyRange {
                        start: range.start.clone(),
                        end: range.end.clone(),
                        limit,
                        mode: direction,
                    })
                    .collect::<Vec<_>>();

                // The server shares a request's batch size among the cursors it pulls at once.
                // The request asks for a fetch batch for each of its ranges, up to one output
                // batch, so each pull asks for at least a fetch batch or a range's read-ahead
                // share.
                let request_batch =
                    NonZeroUsize::new((batch_size.get() * request.len()).min(BATCH_FLUSH_ROWS))
                        .expect("a request holds its first range");
                ctx.store_requests.add(1);
                let stream = ctx.session.range_many(&request, request_batch).await;
                RangeFrames::Many(stream.map_err(external)?)
            };

            let mut scanned = 0;
            let mut last_key = None;
            while let Some(results) = frames.next().await.map_err(external)? {
                for (slot, entries) in results {
                    // Slot 0 is the range being emitted, and the others are read ahead. Entries
                    // that would pass the byte budget are dropped. So is everything their range
                    // returns after them, so the entries held stay the start of the range.
                    if slot > 0 {
                        let read = &mut ahead[held + slot - 1];
                        let bytes = entry_bytes(&entries);
                        if read.cut || ahead_bytes + bytes > READ_AHEAD_BYTES {
                            read.cut = true;
                            continue;
                        }
                        ahead_bytes += bytes;
                        read.entries.extend(entries);
                        continue;
                    }
                    scanned += entries.len();
                    if let Some((key, _)) = entries.last() {
                        last_key = Some(key.clone());
                    }
                    append_range_rows(
                        ctx,
                        index,
                        key_predicate.as_ref(),
                        &entries,
                        &mut output,
                        &mut remaining,
                    )?;

                    // A frame can hold this range's entries in several runs. The scan stops at
                    // the run that meets the limit and evaluates no entry after it.
                    if remaining == 0 {
                        break;
                    }
                }
                if output.row_count() >= flush_threshold.get()
                    && !flush_projected_batch(tx, ctx, &mut output).await?
                {
                    return Ok(());
                }
                if remaining == 0 {
                    break;
                }
            }
            if remaining == 0 || scanned < raw_limit {
                break;
            }
            // Raw limits count entries rejected by decoding or residual validation too
            let Some(last_key) = last_key else { break };
            let Some(rest) = rest_of_range(ctx, range, &last_key, direction)? else {
                break;
            };
            range = rest;
        }
        if remaining == 0 {
            break;
        }
    }
    let _ = flush_projected_batch(tx, ctx, &mut output).await?;
    Ok(())
}

/// A range read ahead of the range a scan is emitting.
struct ReadAhead {
    /// The range as requested.
    range: KeyRange,
    /// Most entries the request asked for.
    limit: usize,
    /// The entries held, from the start of the range in its traversal order.
    entries: Vec<(Key, Bytes)>,
    /// Whether entries the range returned were dropped to stay within [`READ_AHEAD_BYTES`].
    cut: bool,
}

impl ReadAhead {
    /// Whether the range may hold entries past the ones held. It may when it returned every
    /// entry asked for, or when some of them were dropped.
    const fn full(&self) -> bool {
        self.cut || self.entries.len() >= self.limit
    }
}

/// Key and value bytes of `entries`.
fn entry_bytes(entries: &[(Key, Bytes)]) -> usize {
    entries
        .iter()
        .map(|(key, value)| key.len() + value.len())
        .sum()
}

/// Advances `range` past `last_key` in `direction`, or returns `None` when no key lies beyond
/// `last_key` in the keyspace. The returned range may be empty (`start > end`).
fn rest_of_range(
    ctx: &ScanCtx<'_>,
    mut range: KeyRange,
    last_key: &Key,
    direction: RangeMode,
) -> DataFusionResult<Option<KeyRange>> {
    match direction {
        RangeMode::Forward => {
            let next = ctx.key_prefix.next_key(last_key);
            let Some(next) = next.map_err(|e| DataFusionError::External(Box::new(e)))? else {
                return Ok(None);
            };
            range.start = next;
        }
        RangeMode::Reverse => {
            let previous = ctx.key_prefix.previous_key(last_key);
            let Some(previous) = previous.map_err(|e| DataFusionError::External(Box::new(e)))?
            else {
                return Ok(None);
            };
            range.end = previous;
        }
    }
    Ok(Some(range))
}

/// The response frames of one request of a range scan, for one range or for several.
enum RangeFrames {
    One(RangeStream),
    Many(RangeManyStream),
}

impl RangeFrames {
    /// The next frame's entries by the index of their range in the request.
    async fn next(&mut self) -> Result<Option<Vec<(usize, Vec<(Key, Bytes)>)>>, ClientError> {
        Ok(match self {
            Self::One(stream) => stream
                .next_chunk()
                .await?
                .map(|chunk| vec![(0, chunk.rows)]),
            Self::Many(stream) => stream.next_chunk().await?.map(|chunk| chunk.results),
        })
    }
}

/// Decodes `entries` read from a primary-key range, or from the covering index `index` with its
/// `key_predicate`, and appends the rows that match until `remaining` reaches zero.
fn append_range_rows(
    ctx: &ScanCtx<'_>,
    index: Option<&ResolvedIndexSpec>,
    key_predicate: Option<&IndexPredicatePlan>,
    entries: &[(Key, Bytes)],
    output: &mut ProjectedBatchBuilder<'_>,
    remaining: &mut usize,
) -> DataFusionResult<()> {
    let mut rows = Vec::new();
    for (key, value) in entries {
        let row = if let (Some(spec), Some(key_predicate)) = (index, key_predicate) {
            if !key_predicate.matches_key(key) {
                continue;
            }
            let Some(decoded) = decode_secondary_index_key_with_masks(
                ctx.model.table_prefix,
                spec,
                ctx.model,
                key,
                Some(&[]),
                Some(&ctx.access_plan.required_pk_mask),
            ) else {
                continue;
            };
            if value.is_empty() {
                return Err(DataFusionError::Execution(
                    "secondary index entry missing covering payload".into(),
                ));
            }
            ctx.decode_value(decoded.primary_key_values, value, true)?
        } else {
            ctx.decode_row(key, value)?
        };
        let Some(row) = row else { continue };
        if ctx.filter.is_some() {
            rows.push(row);
        } else if *remaining > 0 && output.append_archived_row(&row.0, &row.1)? {
            *remaining -= 1;
        }
    }
    if ctx.filter.is_some() {
        ctx.append_rows(&rows, output, remaining)?;
    }
    Ok(())
}

/// Streams every matching row of several primary-key or covering-index ranges. A response
/// frame mixes the ranges in the order the Store returns them, so only a scan with no row
/// limit and no promised order reads this way.
///
/// ```text
///   ranges     r0  r1  ...  r4095 | r4096  ...
///   requests   [    RangeMany    ]  [ RangeMany ]
/// ```
///
/// One `RangeMany` reads up to [`MAX_RANGE_MANY_RANGES`] ranges at one sequence number. More
/// ranges go in further requests, one after another, and each of those reads its own.
async fn stream_ranges_together(
    tx: &tokio::sync::mpsc::Sender<DataFusionResult<RecordBatch>>,
    ctx: &ScanCtx<'_>,
    ranges: &[KeyRange],
    index: Option<&ResolvedIndexSpec>,
    key_predicate: Option<&IndexPredicatePlan>,
    flush_threshold: NonZeroUsize,
) -> DataFusionResult<()> {
    let external = |error| DataFusionError::External(Box::new(error));
    let ranges = ranges
        .iter()
        .filter(|range| range.start <= range.end)
        .map(|range| RangeManyRange {
            start: range.start.clone(),
            end: range.end.clone(),
            limit: usize::MAX,
            mode: RangeMode::Forward,
        })
        .collect::<Vec<_>>();
    let mut remaining = usize::MAX;
    let mut output = ProjectedBatchBuilder::from_access_plan(ctx.model, ctx.access_plan);
    for request in ranges.chunks(MAX_RANGE_MANY_RANGES) {
        ctx.store_requests.add(1);
        let mut stream = ctx
            .session
            .range_many(request, flush_threshold.max(MIN_FETCH_BATCH_ROWS))
            .await
            .map_err(external)?;
        while let Some(chunk) = stream.next_chunk().await.map_err(external)? {
            let entries = chunk.results.into_iter().flat_map(|(_, rows)| rows);
            let entries = entries.collect::<Vec<_>>();
            append_range_rows(
                ctx,
                index,
                key_predicate,
                &entries,
                &mut output,
                &mut remaining,
            )?;
            if output.row_count() >= flush_threshold.get()
                && !flush_projected_batch(tx, ctx, &mut output).await?
            {
                return Ok(());
            }
        }
    }
    let _ = flush_projected_batch(tx, ctx, &mut output).await?;
    Ok(())
}

fn ordered_ranges<'a>(
    ranges: &'a [KeyRange],
    direction: RangeMode,
) -> Box<dyn Iterator<Item = &'a KeyRange> + Send + 'a> {
    match direction {
        RangeMode::Forward => Box::new(ranges.iter()),
        RangeMode::Reverse => Box::new(ranges.iter().rev()),
    }
}

async fn range_stream_with_direction(
    ctx: &ScanCtx<'_>,
    range: &KeyRange,
    limit: usize,
    batch_size: NonZeroUsize,
    direction: RangeMode,
) -> DataFusionResult<RangeStream> {
    ctx.store_requests.add(1);
    ctx.session
        .range_stream_with_mode(&range.start, &range.end, limit, batch_size, direction)
        .await
        .map_err(|e| DataFusionError::External(Box::new(e)))
}

#[cfg(test)]
mod tests {
    use super::{KvScanExec, MIN_FETCH_BATCH_ROWS};
    use crate::{
        filter::ScanAccessPlan, types::KvTable, IndexSpec, KvSchema, SqlContext, TableColumnConfig,
    };
    use axum::{
        serve::{Listener, ListenerExt},
        Router,
    };
    use bytes::Bytes;
    use commonware_codec::Encode;
    use datafusion::{
        arrow::{
            array::{
                ArrayRef, Date32Array, Decimal128Array, FixedSizeBinaryArray, Float64Array,
                Int64Array, StringArray, TimestampMicrosecondArray, UInt64Array,
            },
            compute::SortOptions,
            datatypes::{DataType, TimeUnit},
            record_batch::RecordBatch,
            util::pretty::pretty_format_batches,
        },
        common::{
            stats::Precision, DataFusionError, Result as DataFusionResult, ScalarValue, Statistics,
        },
        datasource::MemTable,
        logical_expr::{col, in_list, lit},
        physical_expr::{expressions::Column, PhysicalSortExpr},
        physical_plan::{
            collect,
            metrics::{MetricValue, MetricsSet},
            statistics::{StatisticsArgs, StatisticsContext},
            ExecutionPlan, SortOrderPushdownResult,
        },
        prelude::SessionContext as DataFusionSessionContext,
    };
    use exoware_sdk::{
        keys::MAX_KEY_LEN,
        kv_codec::{StoredRow, StoredValue},
        transport::set_tcp_nodelay,
        RangeMode, StoreClient, StoreKeyPrefix,
    };
    use exoware_server::{
        AtSequence, Batch, BatchCursor, BatchRequest, Query, QueryExtra, QueryResult, QueryState,
        RangeRow, RangeSpec, Sequence,
    };
    use futures::TryStreamExt;
    use std::{
        collections::BTreeMap,
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc, Mutex,
        },
    };

    /// Store reads observed while executing a query.
    #[derive(Clone, Debug)]
    enum Request {
        /// A point lookup by its physical Store key.
        Get(Bytes),
        /// A batch of point lookups in request order.
        GetMany(Vec<Bytes>),
        /// An inclusive range read over physical Store keys.
        Range {
            /// Inclusive lower key bound.
            start: Bytes,
            /// Inclusive upper key bound, or empty for no upper bound.
            end: Bytes,
            /// Maximum stored entries the request may return.
            limit: usize,
            /// Whether entries are returned in ascending key order.
            forward: bool,
        },
    }

    /// Stored test data and observations shared with the query service.
    #[derive(Default)]
    struct Rows {
        /// Encoded primary and secondary entries, indexed by physical Store key.
        values: Mutex<BTreeMap<Bytes, Bytes>>,
        /// Reads recorded in arrival order.
        requests: Mutex<Vec<Request>>,
        /// Entries returned by batch lookups and range cursors, including missing lookups.
        returned_rows: Arc<AtomicUsize>,
        /// Key and value bytes returned by batch lookups and range cursors.
        returned_bytes: Arc<AtomicUsize>,
        /// Fewest entries one pull of a range cursor asked for since the last `Fixture::check`.
        smallest_pull: Arc<AtomicUsize>,
        /// Range requests still to fail with a transient error after being recorded.
        failing_ranges: Mutex<usize>,
        /// Requests that read several ranges together. Each of their ranges is also recorded
        /// in `requests` as a range read.
        range_many: AtomicUsize,
    }

    impl Sequence for Rows {
        fn current_sequence(&self) -> u64 {
            7
        }
    }

    /// A range snapshot that records data returned to the test's query client.
    struct Cursor {
        /// Remaining entries in the requested traversal order.
        rows: std::vec::IntoIter<(Bytes, Bytes)>,
        /// Shared count of entries returned by batch lookups and range cursors.
        returned_rows: Arc<AtomicUsize>,
        /// Shared count of returned key and value bytes.
        returned_bytes: Arc<AtomicUsize>,
        /// Shared fewest entries one pull asked for.
        smallest_pull: Arc<AtomicUsize>,
    }

    impl BatchCursor for Cursor {
        type Item = RangeRow;
        async fn next_batch(mut self, request: BatchRequest) -> Result<Batch<Self>, String> {
            let max_items = request.max_items;
            self.smallest_pull
                .fetch_min(max_items.get(), Ordering::SeqCst);
            let rows: Vec<_> = self.rows.by_ref().take(max_items.get()).collect();
            self.returned_rows.fetch_add(rows.len(), Ordering::SeqCst);
            self.returned_bytes.fetch_add(
                rows.iter()
                    .map(|(key, value)| key.len() + value.len())
                    .sum(),
                Ordering::SeqCst,
            );
            let items: Vec<_> = rows;
            Ok(Batch {
                items,
                next: (self.rows.len() != 0).then_some(self),
                extra: QueryExtra::new(),
            })
        }
    }

    impl Query for Rows {
        type RangeCursor = Cursor;
        type LookupCursor = exoware_server::VecLookupCursor;

        async fn get(&self, key: Bytes) -> Result<QueryResult<Option<Bytes>>, String> {
            let sequence_number = self.current_sequence();
            self.requests
                .lock()
                .unwrap()
                .push(Request::Get(key.clone()));
            Ok(QueryResult {
                value: self.values.lock().unwrap().get(&key).cloned(),
                sequence_number,
                extra: QueryExtra::new(),
            })
        }

        async fn get_many(
            &self,
            keys: Vec<Bytes>,
        ) -> Result<exoware_server::AtSequence<Self::LookupCursor>, String> {
            let sequence_number = self.current_sequence();
            self.requests
                .lock()
                .unwrap()
                .push(Request::GetMany(keys.clone()));
            let values = self.values.lock().unwrap();
            let rows: Vec<_> = keys
                .into_iter()
                .rev()
                .map(|key| {
                    let value = values.get(&key).cloned();
                    (key, value)
                })
                .collect();
            self.returned_rows.fetch_add(rows.len(), Ordering::SeqCst);
            self.returned_bytes.fetch_add(
                rows.iter()
                    .map(|(key, value)| key.len() + value.as_ref().map_or(0, Bytes::len))
                    .sum(),
                Ordering::SeqCst,
            );
            Ok(exoware_server::AtSequence {
                value: exoware_server::VecLookupCursor::new(rows, QueryExtra::new()),
                sequence_number,
            })
        }

        async fn range_many(
            &self,
            ranges: Vec<exoware_server::RangeSpec>,
        ) -> Result<exoware_server::AtSequence<Vec<Self::RangeCursor>>, String> {
            self.range_many.fetch_add(1, Ordering::SeqCst);

            // Test data only changes between queries, so each range's own scan reads the same
            // state.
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

        async fn range(&self, spec: RangeSpec) -> Result<AtSequence<Cursor>, String> {
            let RangeSpec {
                start,
                end,
                limit,
                mode,
            } = spec;
            let forward = mode == exoware_server::RangeMode::Forward;
            let sequence_number = self.current_sequence();
            self.requests.lock().unwrap().push(Request::Range {
                start: start.clone(),
                end: end.clone(),
                limit,
                forward,
            });
            let mut failing = self.failing_ranges.lock().unwrap();
            if *failing > 0 {
                *failing -= 1;
                return Err("transient range failure".into());
            }
            drop(failing);
            let mut rows: Vec<_> = self
                .values
                .lock()
                .unwrap()
                .iter()
                .filter(|(key, _)| **key >= start && (end.is_empty() || **key <= end))
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect();
            if !forward {
                rows.reverse();
            }
            rows.truncate(limit);
            Ok(AtSequence {
                value: Cursor {
                    rows: rows.into_iter(),
                    returned_rows: self.returned_rows.clone(),
                    returned_bytes: self.returned_bytes.clone(),
                    smallest_pull: self.smallest_pull.clone(),
                },
                sequence_number,
            })
        }
    }

    /// Identical Store and in-memory tables for checking query results and Store reads.
    struct Fixture {
        /// SQL context backed by the test's Store query service.
        context: crate::SqlContext,
        /// DataFusion context backed by an in-memory reference table.
        native: DataFusionSessionContext,
        /// Stored entries and observations for the current query.
        rows: Arc<Rows>,
        /// Table model and indexes used to encode the test data.
        table: Arc<KvTable>,
        /// Namespace prepended to each table and index key in the Store.
        prefix: StoreKeyPrefix,
        /// Query-service task aborted when the fixture is dropped.
        server: tokio::task::JoinHandle<()>,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            self.server.abort();
        }
    }

    impl Fixture {
        async fn new(
            columns: Vec<TableColumnConfig>,
            primary_key: &[&str],
            indexes: Vec<IndexSpec>,
            arrays: Vec<ArrayRef>,
        ) -> Self {
            let rows = Arc::new(Rows::default());
            let app = Router::new()
                .fallback_service(exoware_server::query_service(QueryState::new(rows.clone())));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .unwrap()
                .tap_io(set_tcp_nodelay);
            let url = format!("http://{}", listener.local_addr().unwrap());
            let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let prefix = StoreKeyPrefix::new(Bytes::from_static(b"scan-tests/")).unwrap();
            let schema = KvSchema::new(StoreClient::new(&url).prefixed(prefix.clone()))
                .table(
                    "orders",
                    columns,
                    primary_key.iter().map(|name| name.to_string()).collect(),
                    indexes,
                )
                .unwrap();
            let table = schema.tables()[0].1.clone();
            let batch = RecordBatch::try_new(table.model.schema.clone(), arrays).unwrap();
            let entries =
                crate::writer::encode_insert_entries(&batch, &table.model, &table.index_specs)
                    .unwrap();
            rows.values.lock().unwrap().extend(
                entries
                    .into_iter()
                    .map(|(key, value)| (prefix.encode_key(&key).unwrap(), value)),
            );
            let context = crate::SqlContext::new(schema.store().clone());
            context.register_schema(schema).unwrap();
            let native = DataFusionSessionContext::new();
            native
                .register_table(
                    "orders",
                    Arc::new(MemTable::try_new(batch.schema(), vec![vec![batch]]).unwrap()),
                )
                .unwrap();
            Self {
                context,
                native,
                rows,
                table,
                prefix,
                server,
            }
        }

        /// Checks result parity and namespace isolation, then returns the observed reads.
        async fn check(&self, sql: &str) -> Vec<Request> {
            let expected = values(&self.native, sql).await.unwrap();
            self.rows.requests.lock().unwrap().clear();
            self.rows.returned_rows.store(0, Ordering::SeqCst);
            self.rows.returned_bytes.store(0, Ordering::SeqCst);
            self.rows.smallest_pull.store(usize::MAX, Ordering::SeqCst);
            let actual = values(self.context.datafusion(), sql).await.unwrap();
            assert_eq!(actual, expected, "{sql}");
            let requests = self.rows.requests.lock().unwrap().clone();
            for request in &requests {
                match request {
                    Request::Get(key) => assert!(self.prefix.matches(key)),
                    Request::GetMany(keys) => {
                        assert!(keys.iter().all(|key| self.prefix.matches(key)))
                    }
                    Request::Range { start, end, .. } => {
                        assert!(self.prefix.matches(start));
                        assert!(self.prefix.matches(end));
                    }
                }
            }
            requests
        }

        fn index_matches(&self, index: usize, key: &Bytes) -> bool {
            let key = self.prefix.decode_key(key).unwrap();
            self.table.index_specs[index].prefix.matches(&key)
        }

        /// Plans the query and returns the optimized physical plan.
        async fn plan(&self, sql: &str) -> Arc<dyn ExecutionPlan> {
            self.context
                .sql(sql)
                .await
                .unwrap()
                .create_physical_plan()
                .await
                .unwrap()
        }

        /// Runs the query's plan and returns the metrics its Store scan recorded.
        async fn scan_metrics(&self, sql: &str) -> MetricsSet {
            let plan = self.plan(sql).await;
            collect(plan.clone(), self.context.datafusion().task_ctx())
                .await
                .unwrap();
            let mut node = plan;
            while let Some(child) = node.children().first() {
                node = (*child).clone();
            }
            node.metrics().expect("the scan must report metrics")
        }

        /// Plans the query and returns its first Store scan with the indented plan text.
        async fn scan(&self, sql: &str) -> (KvScanExec, String) {
            let plan = self.plan(sql).await;
            let rendered = datafusion::physical_plan::displayable(plan.as_ref())
                .indent(true)
                .to_string();
            let mut node = plan;
            while let Some(child) = node.children().first() {
                node = (*child).clone();
            }
            let scan = node
                .downcast_ref::<KvScanExec>()
                .expect("the plan must end in a Store scan");
            (scan.clone(), rendered)
        }

        /// Returns the lines of the scan's box in `EXPLAIN FORMAT TREE`, without its borders.
        async fn tree_box(&self, sql: &str) -> Vec<String> {
            let rows = values(
                self.context.datafusion(),
                &format!("EXPLAIN FORMAT TREE {sql}"),
            )
            .await
            .unwrap();
            rows[0][1]
                .to_string()
                .lines()
                .skip_while(|line| !line.contains("KvScanExec"))
                .take_while(|line| line.contains('│'))
                .map(|line| {
                    line.trim_matches(|c: char| c == '│' || c.is_whitespace())
                        .to_string()
                })
                .collect()
        }
    }

    async fn values(
        ctx: &DataFusionSessionContext,
        sql: &str,
    ) -> DataFusionResult<Vec<Vec<ScalarValue>>> {
        let batches = ctx.sql(sql).await?.collect().await?;
        batches
            .iter()
            .flat_map(|batch| {
                (0..batch.num_rows()).map(|row| {
                    (0..batch.num_columns())
                        .map(|column| ScalarValue::try_from_array(batch.column(column), row))
                        .collect()
                })
            })
            .collect()
    }

    fn column(name: &str, data_type: DataType, nullable: bool) -> TableColumnConfig {
        TableColumnConfig::new(name, data_type, nullable)
    }

    fn index(name: &str, keys: &[&str], cover: &[&str]) -> IndexSpec {
        IndexSpec::lexicographic(name, keys.iter().map(|name| name.to_string()).collect())
            .unwrap()
            .with_cover_columns(cover.iter().map(|name| name.to_string()).collect())
    }

    /// Summarizes each request as its kind with the entry limit of a range read or the key
    /// count of a lookup.
    fn shape(requests: &[Request]) -> Vec<(&'static str, usize)> {
        requests
            .iter()
            .map(|request| match request {
                Request::Get(_) => ("Get", 1),
                Request::GetMany(keys) => ("GetMany", keys.len()),
                Request::Range { limit, .. } => ("Range", *limit),
            })
            .collect()
    }

    #[tokio::test]
    async fn limit_counts_only_rows_with_valid_projected_values() {
        // Both tables start with one valid row, and each limited query must return it.
        let fixture = Fixture::new(
            vec![
                column("id", DataType::Int64, false),
                column("tag", DataType::Int64, false),
                column("amount", DataType::Int64, false),
            ],
            &["id"],
            vec![index("tag", &["tag"], &[])],
            vec![
                Arc::new(Int64Array::from(vec![2])),
                Arc::new(Int64Array::from(vec![7])),
                Arc::new(Int64Array::from(vec![42])),
            ],
        )
        .await;

        // This row decodes successfully, but its nonnullable projection is invalid.
        // It precedes the valid row in both the primary and secondary key order.
        let invalid = RecordBatch::try_new(
            fixture.table.model.schema.clone(),
            vec![
                Arc::new(Int64Array::from(vec![0])),
                Arc::new(Int64Array::from(vec![7])),
                Arc::new(Int64Array::from(vec![999])),
            ],
        )
        .unwrap();
        let entries = crate::writer::encode_insert_entries(
            &invalid,
            &fixture.table.model,
            &fixture.table.index_specs,
        )
        .unwrap();
        fixture
            .rows
            .values
            .lock()
            .unwrap()
            .extend(entries.into_iter().map(|(key, value)| {
                let value = if fixture.table.model.primary_key_prefix.matches(&key) {
                    StoredRow {
                        values: vec![None, Some(StoredValue::Int64(7)), None],
                    }
                    .encode()
                } else {
                    value
                };
                (fixture.prefix.encode_key(&key).unwrap(), value)
            }));

        // Range retries, residual filtering, point reads, and index lookups all
        // count accepted output rows rather than decoded or fetched entries.
        for sql in [
            "SELECT amount FROM orders LIMIT 1",
            "SELECT amount FROM orders WHERE id % 2 = 0 LIMIT 1",
            "SELECT amount FROM orders WHERE id IN (0, 2) LIMIT 1",
            "SELECT amount FROM orders WHERE tag = 7 LIMIT 1",
        ] {
            let requests = fixture.check(sql).await;
            assert!(
                fixture.rows.returned_rows.load(Ordering::SeqCst) >= 2,
                "{sql}"
            );
            if sql.contains("IN") {
                assert!(requests.iter().all(|r| matches!(r, Request::GetMany(_))));
            } else if sql.contains("tag") {
                assert!(requests.iter().any(|r| matches!(r, Request::GetMany(_))));
                assert!(requests.iter().any(|r| matches!(
                    r, Request::Range { start, .. } if fixture.index_matches(0, start)
                )));
            } else {
                assert!(requests.iter().all(|r| matches!(r, Request::Range { .. })));
            }
        }
    }

    #[tokio::test]
    async fn limit_spans_output_batches_without_resetting_the_budget() {
        // One row past a full flush makes the limit span two output batches. Rows beyond
        // the limit would surface a budget that resets after the first flush.
        let limit = super::BATCH_FLUSH_ROWS + 1;
        let count = limit + 5;
        let fixture = Fixture::new(
            vec![
                column("id", DataType::Int64, false),
                column("tag", DataType::Int64, false),
                column("amount", DataType::Int64, false),
            ],
            &["id"],
            vec![index("tag", &["tag"], &[])],
            vec![
                Arc::new(Int64Array::from_iter_values(0..count as i64)),
                Arc::new(Int64Array::from(vec![7; count])),
                Arc::new(Int64Array::from_iter_values(0..count as i64)),
            ],
        )
        .await;

        // Range scans, point reads, and index lookups must each stop at the limit.
        let points = (0..count as i64).map(lit).collect();
        for filters in [
            vec![],
            vec![in_list(col("id"), points, false)],
            vec![col("tag").eq(lit(7i64))],
        ] {
            // Execute the scan node itself so the test sees the batches it emits.
            let scan = KvScanExec::try_new(
                &fixture.table,
                &fixture.context.datafusion().state(),
                Some(&vec![2]),
                &filters,
                Some(limit),
            )
            .unwrap();
            let batches = scan
                .execute(0, fixture.context.datafusion().task_ctx())
                .unwrap()
                .try_collect::<Vec<_>>()
                .await
                .unwrap();

            // The first batch must be full and the second must hold only the last row
            // the limit allows, with the first `limit` amounts in key order.
            assert_eq!(
                batches
                    .iter()
                    .map(RecordBatch::num_rows)
                    .collect::<Vec<_>>(),
                [super::BATCH_FLUSH_ROWS, 1]
            );
            let amounts = batches.iter().flat_map(|batch| {
                batch
                    .column(0)
                    .as_any()
                    .downcast_ref::<Int64Array>()
                    .unwrap()
                    .values()
                    .iter()
                    .copied()
            });
            assert!(amounts.eq(0..limit as i64));
        }
    }

    #[tokio::test]
    async fn limit_continues_after_invalid_value_at_namespace_key_capacity() {
        let width = exoware_sdk::keys::MAX_KEY_LEN - b"scan-tests/".len() - 1;
        let invalid_pk = vec![0; width];
        let mut valid_pk = invalid_pk.clone();
        valid_pk[width - 1] = 1;
        let fixture = Fixture::new(
            vec![
                column("id", DataType::FixedSizeBinary(width as i32), false),
                column("amount", DataType::Int64, false),
            ],
            &["id"],
            vec![],
            vec![
                Arc::new(FixedSizeBinaryArray::try_from_iter([valid_pk].into_iter()).unwrap()),
                Arc::new(Int64Array::from(vec![42])),
            ],
        )
        .await;
        let logical_key = crate::codec::encode_primary_key(
            fixture.table.model.table_prefix,
            &[&crate::types::CellValue::FixedSizeBinary(invalid_pk)],
            &fixture.table.model,
        )
        .unwrap();
        let invalid_key = fixture.prefix.encode_key(&logical_key).unwrap();
        assert_eq!(invalid_key.len(), exoware_sdk::keys::MAX_KEY_LEN);
        let next_key = exoware_sdk::keys::next_key(&invalid_key).unwrap();
        fixture
            .rows
            .values
            .lock()
            .unwrap()
            .insert(invalid_key, Bytes::from_static(b"invalid row"));

        let requests = fixture.check("SELECT amount FROM orders LIMIT 1").await;
        assert_eq!(requests.len(), 2);
        assert_eq!(fixture.rows.returned_rows.load(Ordering::SeqCst), 2);
        for (i, request) in requests.iter().enumerate() {
            let Request::Range {
                start,
                end,
                limit,
                forward,
            } = request
            else {
                panic!("expected Range, got {request:?}");
            };
            assert_eq!(*limit, 1);
            assert!(*forward);
            assert!(start.len() <= exoware_sdk::keys::MAX_KEY_LEN);
            assert!(end.len() <= exoware_sdk::keys::MAX_KEY_LEN);
            if i == 1 {
                assert_eq!(start, &next_key);
            }
        }
    }

    #[tokio::test]
    async fn reverse_limit_stops_at_empty_predecessor() {
        let fixture = Fixture::new(
            vec![column("id", DataType::Int64, false)],
            &["id"],
            vec![],
            vec![Arc::new(Int64Array::from(vec![1]))],
        )
        .await;
        let key = fixture
            .prefix
            .encode_key(&Bytes::from_static(&[0]))
            .unwrap();
        fixture
            .rows
            .values
            .lock()
            .unwrap()
            .insert(key, Bytes::new());

        let requests = fixture
            .check("SELECT id FROM orders ORDER BY id DESC LIMIT 2")
            .await;
        assert!(
            matches!(
                requests.as_slice(),
                [Request::Range {
                    forward: false,
                    limit: 2,
                    ..
                }]
            ),
            "{requests:?}"
        );
        assert_eq!(fixture.rows.returned_rows.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn residuals_preserve_casts_nulls_functions_and_limits() {
        let fixture = Fixture::new(
            vec![
                column("id", DataType::Int64, false),
                column("status", DataType::Utf8, true),
                column("amount", DataType::Int64, false),
            ],
            &["id"],
            vec![],
            vec![
                Arc::new(Int64Array::from(vec![1, 2, 3, 4])),
                Arc::new(StringArray::from(vec![
                    Some("open"),
                    Some("12"),
                    None,
                    Some("closed"),
                ])),
                Arc::new(Int64Array::from(vec![10, 20, 30, 40])),
            ],
        )
        .await;
        for sql in [
        "SELECT id FROM orders WHERE TRY_CAST(status AS BIGINT) IS NULL ORDER BY id",
        "SELECT id FROM orders WHERE TRY_CAST(status AS BIGINT) IS NOT NULL ORDER BY id",
        "SELECT id FROM orders WHERE CAST(id AS VARCHAR) = '2' ORDER BY id",
        "SELECT id FROM orders WHERE upper(status) = 'OPEN' ORDER BY id",
        "SELECT id FROM orders WHERE coalesce(status, 'missing') = 'missing' ORDER BY id",
        "SELECT id FROM orders WHERE id > 0 AND CAST(amount AS DOUBLE) / 3 > 8.5 ORDER BY id DESC LIMIT 1",
        "SELECT id FROM orders WHERE id > 0 AND (status LIKE 'op%' OR amount % 3 = 0) ORDER BY id DESC LIMIT 1",
        "SELECT id FROM orders WHERE CASE WHEN status IS NULL THEN TRUE ELSE amount > 30 END ORDER BY id",
        "SELECT 1 FROM orders WHERE upper(status) = 'OPEN'",
        "SELECT 1 FROM orders WHERE TRY_CAST(status AS BIGINT) IS NULL LIMIT 1",
        "SELECT id FROM orders WHERE id > 0 AND random() >= 0 ORDER BY id DESC LIMIT 2",
        "SELECT id FROM orders WHERE NULL",
    ] { fixture.check(sql).await; }
    }

    #[tokio::test]
    async fn numeric_points_batch_missing_keys_and_restore_wire_order() {
        let fixture = Fixture::new(
            vec![
                column("id", DataType::UInt64, false),
                column("amount", DataType::Int64, false),
            ],
            &["id"],
            vec![],
            vec![
                Arc::new(UInt64Array::from(vec![1, 3, 7, u64::MAX])),
                Arc::new(Int64Array::from(vec![10, 30, 70, 90])),
            ],
        )
        .await;
        let requests = fixture.check("SELECT id, amount FROM orders WHERE id IN (1, 2, 7, 18446744073709551615) ORDER BY id DESC").await;
        assert!(
            matches!(requests.as_slice(), [Request::GetMany(keys)] if keys.len() == 4),
            "{requests:?}"
        );
        let requests = fixture.check("SELECT id, amount FROM orders WHERE id IN (1, 2, 3, 7) AND abs(amount - 70) < 1 ORDER BY id LIMIT 1").await;
        assert!(
            matches!(requests.as_slice(), [Request::GetMany(keys)] if keys.len() == 4),
            "{requests:?}"
        );
    }

    #[tokio::test]
    async fn string_points_batch_missing_keys_and_residual_limit() {
        let fixture = Fixture::new(
            vec![
                column("id", DataType::Utf8, false),
                column("amount", DataType::Int64, false),
            ],
            &["id"],
            vec![],
            vec![
                Arc::new(StringArray::from(vec!["a", "b", "c", "d"])),
                Arc::new(Int64Array::from(vec![10, 20, 30, 40])),
            ],
        )
        .await;
        let requests = fixture
            .check("SELECT id FROM orders WHERE id IN ('missing', 'a', 'd', 'b') ORDER BY id DESC")
            .await;
        assert!(
            matches!(requests.as_slice(), [Request::GetMany(keys)] if keys.len() == 4),
            "{requests:?}"
        );
        let overlong = "x".repeat(exoware_sdk::keys::MAX_KEY_LEN + 1);
        fixture
            .check(&format!(
                "SELECT id FROM orders WHERE id IN ('a', '{overlong}') ORDER BY id"
            ))
            .await;
        fixture
            .check(&format!(
                "SELECT id FROM orders WHERE id IN ('{overlong}', '{overlong}y') ORDER BY id"
            ))
            .await;
        let requests = fixture.check("SELECT id FROM orders WHERE id IN ('a', 'b', 'c', 'd') AND amount > 25 ORDER BY id LIMIT 1").await;
        assert!(
            matches!(requests.as_slice(), [Request::GetMany(keys)] if keys.len() == 4),
            "{requests:?}"
        );
    }

    #[tokio::test]
    async fn composite_point_products_restore_descending_order() {
        let fixture = Fixture::new(
            vec![
                column("tenant", DataType::Utf8, false),
                column("version", DataType::Int64, false),
                column("amount", DataType::Int64, false),
            ],
            &["tenant", "version"],
            vec![],
            vec![
                Arc::new(StringArray::from(vec!["a", "a", "a", "b", "b", "b"])),
                Arc::new(Int64Array::from(vec![1, 2, 3, 1, 2, 3])),
                Arc::new(Int64Array::from(vec![10, 20, 30, 40, 50, 60])),
            ],
        )
        .await;
        let requests = fixture.check("SELECT tenant, version, amount FROM orders WHERE tenant IN ('a', 'b') AND version IN (1, 3, 99) ORDER BY tenant DESC, version DESC").await;
        assert!(
            matches!(requests.as_slice(), [Request::GetMany(keys)] if keys.len() == 6),
            "{requests:?}"
        );
        fixture.check("SELECT tenant, version FROM orders WHERE tenant IN ('a', 'b') AND version IN (1, 3, 99) AND amount > 20 ORDER BY tenant DESC, version DESC LIMIT 2").await;
    }

    /// IN lists on every primary-key column are read as points that enforce the predicate.
    #[tokio::test]
    async fn in_list_point_products_are_exact() {
        let fixture = Fixture::new(
            vec![
                column("a", DataType::Utf8, false),
                column("b", DataType::Int64, false),
                column("amount", DataType::Int64, false),
            ],
            &["a", "b"],
            vec![],
            vec![
                Arc::new(StringArray::from(vec!["x", "x", "y", "y", "z"])),
                Arc::new(Int64Array::from(vec![1, 2, 1, 2, 1])),
                Arc::new(Int64Array::from(vec![10, 20, 30, 40, 50])),
            ],
        )
        .await;

        // Duplicate members and absent keys change only which points are read.
        for (predicate, points) in [
            ("a IN ('x', 'y') AND b IN (1, 2)", 4),
            ("a IN ('y', 'x', 'y', 'w') AND b IN (2, 1, 1, 9)", 9),
        ] {
            let sql = format!("SELECT a, b, amount FROM orders WHERE {predicate} ORDER BY a, b");
            let (scan, rendered) = fixture.scan(&sql).await;
            assert!(scan.filter.is_none(), "{predicate} must keep no row filter");
            assert!(
                rendered.contains("mode=primary_key_points, ")
                    && rendered
                        .contains(&format!("exact=true, row_recheck=false, ranges={points}, ")),
                "{predicate} must read {points} exact points\n{rendered}"
            );
            assert_eq!(
                shape(&fixture.check(&sql).await),
                [("GetMany", points)],
                "{predicate}"
            );
        }

        // A limit sizes the first lookup. A key without a row disproves that each key yields
        // one, so the next lookup must take the remaining keys together.
        for (predicate, order, lookups) in [
            ("a IN ('x', 'y') AND b IN (1, 2)", "a, b", vec![1]),
            ("a IN ('x', 'y') AND b IN (1, 2)", "a DESC, b DESC", vec![1]),
            ("a IN ('w', 'x') AND b IN (1, 2)", "a, b", vec![1, 3]),
        ] {
            let sql = format!(
                "SELECT a, b, amount FROM orders WHERE {predicate} ORDER BY {order} LIMIT 1"
            );
            assert_eq!(
                shape(&fixture.check(&sql).await),
                lookups
                    .into_iter()
                    .map(|keys| ("GetMany", keys))
                    .collect::<Vec<_>>(),
                "{sql}"
            );
        }

        // The points cannot enforce a predicate on a value column or an unsupported predicate,
        // so the row filter and the minimum lookup batch stay.
        for residual in ["amount > 15", "b % 2 = 0"] {
            let sql = format!(
                "SELECT a, b, amount FROM orders WHERE a IN ('x', 'y') AND b IN (1, 2) \
                 AND {residual} ORDER BY a, b LIMIT 1"
            );
            let (scan, rendered) = fixture.scan(&sql).await;
            assert!(scan.filter.is_some(), "{residual} must keep the row filter");
            assert!(
                rendered.contains("mode=primary_key_points, ")
                    && rendered.contains("exact=false, row_recheck=true, ranges=4, "),
                "{residual} must recheck rows\n{rendered}"
            );
            assert_eq!(shape(&fixture.check(&sql).await), [("GetMany", 4)], "{sql}");
        }

        // A range on a key column is read as key ranges. They do not enforce the constraint
        // after the first IN list, so the row filter stays.
        let sql = "SELECT a, b, amount FROM orders WHERE a IN ('x', 'y') AND b >= 2 ORDER BY a, b";
        let (scan, rendered) = fixture.scan(sql).await;
        assert!(scan.filter.is_some(), "key ranges must keep the row filter");
        assert!(rendered.contains("mode=primary_key, "), "{rendered}");
        fixture.check(sql).await;
    }

    #[tokio::test]
    async fn covering_selection_includes_projected_and_residual_columns() {
        let fixture = Fixture::new(
            vec![
                column("id", DataType::Int64, false),
                column("status", DataType::Utf8, false),
                column("amount", DataType::Int64, false),
            ],
            &["id"],
            vec![
                index("plain", &["status"], &[]),
                index("cover", &["status"], &["amount"]),
            ],
            vec![
                Arc::new(Int64Array::from(vec![1, 2, 3])),
                Arc::new(StringArray::from(vec!["open", "closed", "open"])),
                Arc::new(Int64Array::from(vec![10, 20, 30])),
            ],
        )
        .await;
        let requests = fixture
            .check("SELECT amount FROM orders WHERE status = 'open' ORDER BY amount")
            .await;
        assert!(
            matches!(requests.as_slice(), [Request::Range { start, .. }] if fixture.index_matches(1, start)),
            "{requests:?}"
        );
        let requests = fixture
            .check(
                "SELECT id FROM orders WHERE status = 'open' AND abs(amount - 30) < 1 ORDER BY id",
            )
            .await;
        assert!(
            matches!(requests.as_slice(), [Request::Range { start, .. }] if fixture.index_matches(1, start)),
            "{requests:?}"
        );
    }

    #[tokio::test]
    async fn covering_index_supplies_reverse_suffix_order_and_limit() {
        let fixture = Fixture::new(
            vec![
                column("id", DataType::Int64, false),
                column("account", DataType::Int64, false),
                column("height", DataType::Int64, false),
                column("payload", DataType::Utf8, false),
            ],
            &["id"],
            vec![index(
                "account_height",
                &["account", "height"],
                &["payload"],
            )],
            vec![
                Arc::new(Int64Array::from(vec![1, 2, 3, 4, 5])),
                Arc::new(Int64Array::from(vec![7, 7, 7, 7, 8])),
                Arc::new(Int64Array::from(vec![10, 20, 30, 40, 99])),
                Arc::new(StringArray::from(vec!["a", "b", "c", "d", "other"])),
            ],
        )
        .await;
        let requests = fixture
            .check(
                "SELECT height, payload FROM orders WHERE account = 7 ORDER BY height DESC LIMIT 2",
            )
            .await;
        assert!(
            matches!(requests.as_slice(), [Request::Range { start, forward: false, limit: 2, .. }] if fixture.index_matches(0, start)),
            "{requests:?}"
        );
        let requests = fixture.check("SELECT height, payload FROM orders WHERE account = 7 AND upper(payload) <> 'D' ORDER BY height DESC LIMIT 2").await;
        assert!(
            matches!(
                requests.as_slice(),
                [Request::Range {
                    forward: false,
                    limit: usize::MAX,
                    ..
                }]
            ),
            "{requests:?}"
        );
        fixture
            .check(
                "SELECT height FROM orders WHERE account = 7 ORDER BY height DESC LIMIT 1 OFFSET 2",
            )
            .await;
    }

    #[tokio::test]
    async fn sort_pushdown_ignores_constant_key_prefix_columns() {
        for indexed in [false, true] {
            let fixture = Fixture::new(
                vec![
                    column("a", DataType::Int64, false),
                    column("b", DataType::Int64, false),
                ],
                if indexed { &["b"] } else { &["a", "b"] },
                if indexed {
                    vec![index("a", &["a"], &[])]
                } else {
                    vec![]
                },
                vec![
                    Arc::new(Int64Array::from(vec![1, 1, 1, 1, 2])),
                    Arc::new(Int64Array::from(vec![1, 2, 3, 4, 5])),
                ],
            )
            .await;
            for (columns, ordering, forward) in [
                ("a, b", "b", true),
                ("a, b", "a, b", true),
                ("a, b", "a DESC, b DESC", false),
                ("a, b", "a ASC, b DESC", false),
                ("a, b", "b ASC, a DESC", true),
                ("b, a", "a, b DESC", false),
                ("a", "a DESC", true),
            ] {
                let sql =
                    format!("SELECT {columns} FROM orders WHERE a = 1 ORDER BY {ordering} LIMIT 2");
                let plan = fixture
                    .context
                    .sql(&sql)
                    .await
                    .unwrap()
                    .create_physical_plan()
                    .await
                    .unwrap();
                let rendered = datafusion::physical_plan::displayable(plan.as_ref())
                    .indent(true)
                    .to_string();
                assert!(
                    !rendered.contains("SortExec"),
                    "{sql} (indexed={indexed})\n{rendered}"
                );
                let requests = fixture.check(&sql).await;
                assert!(
                    matches!(requests.as_slice(), [Request::Range { start, limit: 2, forward: actual, .. }]
                    if *actual == forward && (!indexed || fixture.index_matches(0, start))),
                    "{sql} (indexed={indexed}): {requests:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn covering_index_with_multiple_prefix_values_retains_global_sort() {
        let fixture = Fixture::new(
            vec![
                column("id", DataType::Int64, false),
                column("status", DataType::Utf8, false),
                column("amount", DataType::Int64, false),
            ],
            &["id"],
            vec![index("status_amount", &["status", "amount"], &[])],
            vec![
                Arc::new(Int64Array::from(vec![1, 2, 3, 4])),
                Arc::new(StringArray::from(vec!["a", "a", "z", "z"])),
                Arc::new(Int64Array::from(vec![30, 10, 40, 20])),
            ],
        )
        .await;
        for sql in [
            "SELECT amount FROM orders WHERE status IN ('a', 'z') ORDER BY amount LIMIT 3",
            "SELECT amount FROM orders WHERE status IN ('a', 'z') ORDER BY amount DESC LIMIT 3",
        ] {
            let requests = fixture.check(sql).await;
            assert!(
                requests.iter().all(|request| matches!(request,
                    Request::Range { start, .. } if fixture.index_matches(0, start)
                )),
                "{requests:?}"
            );
        }
    }

    #[tokio::test]
    async fn bounded_point_expansion_handles_large_lists_and_products() {
        let fixture = Fixture::new(
            vec![column("id", DataType::Int64, false)],
            &["id"],
            vec![],
            vec![Arc::new(Int64Array::from(vec![1, 257, 513]))],
        )
        .await;
        let list = (0..257)
            .map(|i| (2 * i + 1).to_string())
            .collect::<Vec<_>>()
            .join(",");
        let requests = fixture
            .check(&format!(
                "SELECT id FROM orders WHERE id IN ({list}) ORDER BY id DESC"
            ))
            .await;
        assert!(
            matches!(requests.as_slice(), [Request::GetMany(keys)] if keys.len() == 257),
            "{requests:?}"
        );

        let fixture = Fixture::new(
            vec![
                column("tenant", DataType::Utf8, false),
                column("version", DataType::Int64, false),
            ],
            &["tenant", "version"],
            vec![],
            vec![
                Arc::new(StringArray::from(vec![
                    "tenant00", "tenant00", "tenant64", "other",
                ])),
                Arc::new(Int64Array::from(vec![0, 64, 64, 0])),
            ],
        )
        .await;
        let tenants = (0..65)
            .map(|i| format!("'tenant{i:02}'"))
            .collect::<Vec<_>>()
            .join(",");
        let versions = (0..65).map(|i| i.to_string()).collect::<Vec<_>>().join(",");
        let requests = fixture.check(&format!("SELECT tenant, version FROM orders WHERE tenant IN ({tenants}) AND version IN ({versions}) ORDER BY tenant, version")).await;
        assert!(
            requests
                .iter()
                .any(|request| matches!(request, Request::Range { .. })),
            "{requests:?}"
        );
        assert!(
            requests
                .iter()
                .all(|request| !matches!(request, Request::GetMany(keys) if keys.len() > 4096)),
            "{requests:?}"
        );
    }

    #[tokio::test]
    async fn decimal_scale_and_timestamp_casts_preserve_predicate_results() {
        for indexed in [false, true] {
            let fixture = Fixture::new(
                vec![
                    column("id", DataType::Int64, false),
                    column("amount", DataType::Decimal128(12, 2), !indexed),
                    column(
                        "happened_at",
                        DataType::Timestamp(TimeUnit::Microsecond, None),
                        !indexed,
                    ),
                ],
                &["id"],
                if indexed {
                    vec![
                        index("amount", &["amount"], &[]),
                        index("happened_at", &["happened_at"], &[]),
                    ]
                } else {
                    vec![]
                },
                vec![
                    Arc::new(Int64Array::from(if indexed {
                        vec![1, 2, 3, 4]
                    } else {
                        vec![1, 2, 3, 4, 5]
                    })),
                    Arc::new(
                        Decimal128Array::from(if indexed {
                            vec![Some(100), Some(199), Some(200), Some(201)]
                        } else {
                            vec![Some(100), Some(199), Some(200), Some(201), None]
                        })
                        .with_precision_and_scale(12, 2)
                        .unwrap(),
                    ),
                    Arc::new(TimestampMicrosecondArray::from(if indexed {
                        vec![Some(0), Some(1), Some(1_000_000), Some(1_000_001)]
                    } else {
                        vec![Some(0), Some(1), Some(1_000_000), Some(1_000_001), None]
                    })),
                ],
            )
            .await;
            for sql in [
            "SELECT id FROM orders WHERE amount > 1.995 ORDER BY id",
            "SELECT id FROM orders WHERE amount = CAST(2 AS DECIMAL(12, 2)) ORDER BY id",
            "SELECT id FROM orders WHERE CAST(amount AS DECIMAL(12, 1)) = 2.0 ORDER BY id",
            "SELECT id FROM orders WHERE CAST(amount AS DOUBLE) < 2.001 ORDER BY id",
            "SELECT id FROM orders WHERE amount IS NULL ORDER BY id",
            "SELECT id FROM orders WHERE happened_at > TIMESTAMP '1970-01-01 00:00:01' ORDER BY id",
            "SELECT id FROM orders WHERE happened_at = TIMESTAMP '1970-01-01 00:00:00.000001' ORDER BY id",
            "SELECT id FROM orders WHERE CAST(happened_at AS BIGINT) > 1000000 ORDER BY id",
            "SELECT id FROM orders WHERE CAST(happened_at AS DATE) = DATE '1970-01-01' ORDER BY id",
            "SELECT id FROM orders WHERE happened_at IS NULL ORDER BY id",
        ] {
            fixture.check(&format!("{sql} /* indexed={indexed} */")).await;
        }
        }
    }

    #[tokio::test]
    async fn timestamp_units_coerce_comparisons() {
        for indexed in [false, true] {
            let fixture = Fixture::new(
                vec![
                    column("id", DataType::Int64, false),
                    column(
                        "happened_at",
                        DataType::Timestamp(TimeUnit::Microsecond, None),
                        false,
                    ),
                ],
                &["id"],
                if indexed {
                    vec![index("happened_at", &["happened_at"], &[])]
                } else {
                    vec![]
                },
                vec![
                    Arc::new(Int64Array::from_iter_values(0..7)),
                    Arc::new(TimestampMicrosecondArray::from_iter_values(-3..4)),
                ],
            )
            .await;
            for (unit, value) in [
                ("Microsecond", -2),
                ("Microsecond", 2),
                ("Nanosecond", -2000),
                ("Nanosecond", -1500),
                ("Nanosecond", 1500),
                ("Nanosecond", 2000),
            ] {
                let literal = format!("arrow_cast({value}, 'Timestamp({unit}, None)')");
                for op in ["=", "<", "<=", ">", ">="] {
                    for predicate in [
                        format!("happened_at {op} {literal}"),
                        format!("{literal} {op} happened_at"),
                    ] {
                        let requests = fixture
                            .check(&format!(
                                "SELECT id FROM orders WHERE {predicate} ORDER BY id"
                            ))
                            .await;
                        if indexed && unit == "Microsecond" {
                            assert!(
                                requests.iter().any(|request| matches!(request,
                                    Request::Range { start, .. } if fixture.index_matches(0, start)
                                )),
                                "{predicate}: {requests:?}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn covering_predicates_reject_rows_before_base_lookups() {
        let fixture = Fixture::new(
            vec![
                column("id", DataType::Int64, false),
                column("status", DataType::Utf8, false),
                column("amount", DataType::Int64, false),
                column("payload", DataType::Utf8, false),
            ],
            &["id"],
            vec![index("status_amount", &["status"], &["amount"])],
            vec![
                Arc::new(Int64Array::from(vec![1, 2, 3, 4])),
                Arc::new(StringArray::from(vec!["open", "open", "closed", "open"])),
                Arc::new(Int64Array::from(vec![10, 20, 30, 40])),
                Arc::new(StringArray::from(vec!["a", "b", "c", "d"])),
            ],
        )
        .await;
        let requests = fixture.check("SELECT payload FROM orders WHERE status = 'open' AND abs(amount - 40) < 1 ORDER BY payload").await;
        let lookup_keys: Vec<_> = requests
            .iter()
            .filter_map(|request| match request {
                Request::GetMany(keys) => Some(keys),
                _ => None,
            })
            .flatten()
            .collect();
        assert_eq!(lookup_keys.len(), 1, "{requests:?}");
        assert!(
            matches!(requests.first(), Some(Request::Range { start, .. }) if fixture.index_matches(0, start)),
            "{requests:?}"
        );
    }

    #[tokio::test]
    async fn full_primary_points_win_over_secondary_filters() {
        let fixture = Fixture::new(
            vec![
                column("id", DataType::Utf8, false),
                column("status", DataType::Utf8, false),
            ],
            &["id"],
            vec![index("status", &["status"], &[])],
            vec![
                Arc::new(StringArray::from(vec!["a", "b", "c"])),
                Arc::new(StringArray::from(vec!["open", "open", "closed"])),
            ],
        )
        .await;
        let requests = fixture
            .check("SELECT id FROM orders WHERE id = 'b' AND status = 'open'")
            .await;
        assert!(
            matches!(requests.as_slice(), [Request::GetMany(keys)] if keys.len() == 1),
            "{requests:?}"
        );
    }

    #[tokio::test]
    async fn float_predicates_preserve_total_order_with_and_without_indexes() {
        for indexed in [false, true] {
            let fixture = Fixture::new(
                vec![
                    column("id", DataType::Int64, false),
                    column("score", DataType::Float64, false),
                ],
                &["id"],
                if indexed {
                    vec![index("score", &["score"], &[])]
                } else {
                    vec![]
                },
                vec![
                    Arc::new(Int64Array::from(vec![1, 2, 3, 4, 5, 6, 7, 8])),
                    Arc::new(Float64Array::from(vec![
                        -f64::NAN,
                        f64::NEG_INFINITY,
                        -0.0,
                        0.0,
                        1.0,
                        f64::INFINITY,
                        f64::NAN,
                        f64::from_bits(f64::NAN.to_bits() + 1),
                    ])),
                ],
            )
            .await;
            for sql in [
                "SELECT id FROM orders WHERE score = 0.0 ORDER BY id",
                "SELECT id FROM orders WHERE score = CAST('-0' AS DOUBLE) ORDER BY id",
                "SELECT id FROM orders WHERE score >= 0.0 ORDER BY id",
                "SELECT id FROM orders WHERE score < 0.0 ORDER BY id",
                "SELECT id FROM orders WHERE score > CAST('Infinity' AS DOUBLE) ORDER BY id",
                "SELECT id FROM orders WHERE score <= CAST('-Infinity' AS DOUBLE) ORDER BY id",
                "SELECT id FROM orders WHERE score = CAST('NaN' AS DOUBLE) ORDER BY id",
                "SELECT id FROM orders WHERE score >= CAST('NaN' AS DOUBLE) ORDER BY id",
                "SELECT id FROM orders WHERE score <= CAST('-NaN' AS DOUBLE) ORDER BY id",
                "SELECT id FROM orders WHERE score <> 0.0 ORDER BY id",
            ] {
                fixture
                    .check(&format!("{sql} /* indexed={indexed} */"))
                    .await;
            }
        }
    }

    /// Float64 index keys and DataFusion sorts both use IEEE total order, so a covering index
    /// serves ORDER BY and LIMIT without a sort.
    #[tokio::test]
    async fn float_index_keys_serve_sort_order() {
        let fixture = Fixture::new(
            vec![
                column("id", DataType::Int64, false),
                column("score", DataType::Float64, false),
            ],
            &["id"],
            vec![index("score", &["score"], &[])],
            vec![
                Arc::new(Int64Array::from(vec![1, 2, 3, 4, 5, 6, 7, 8])),
                Arc::new(Float64Array::from(vec![
                    f64::NAN,
                    1.0,
                    -0.0,
                    f64::NEG_INFINITY,
                    f64::from_bits(f64::NAN.to_bits() + 1),
                    0.0,
                    -f64::NAN,
                    f64::INFINITY,
                ])),
            ],
        )
        .await;
        for (sql, forward, limit) in [
            (
                "SELECT score, id FROM orders WHERE score >= CAST('-NaN' AS DOUBLE) ORDER BY score",
                true,
                None,
            ),
            (
                "SELECT score, id FROM orders WHERE score >= CAST('-NaN' AS DOUBLE) ORDER BY score LIMIT 7",
                true,
                Some(7),
            ),
            (
                "SELECT score, id FROM orders WHERE score >= CAST('-NaN' AS DOUBLE) ORDER BY score DESC LIMIT 7",
                false,
                Some(7),
            ),
            (
                "SELECT score FROM orders WHERE score <= CAST('NaN' AS DOUBLE) ORDER BY score DESC LIMIT 3",
                false,
                Some(3),
            ),
        ] {
            let plan = fixture
                .context
                .sql(sql)
                .await
                .unwrap()
                .create_physical_plan()
                .await
                .unwrap();
            let rendered = datafusion::physical_plan::displayable(plan.as_ref())
                .indent(true)
                .to_string();
            assert!(!rendered.contains("SortExec"), "{sql}\n{rendered}");
            let requests = fixture.check(sql).await;
            assert!(
                matches!(requests.as_slice(), [Request::Range { start, forward: actual, limit: actual_limit, .. }]
                if *actual == forward && limit.is_none_or(|limit| limit == *actual_limit) && fixture.index_matches(0, start)),
                "{sql}: {requests:?}"
            );
        }

        // SQL equality on zero matches both signed zeros. They are distinct keys, so the
        // equality does not fix the leading column for a sort on the next one.
        let fixture = Fixture::new(
            vec![
                column("id", DataType::Int64, false),
                column("score", DataType::Float64, false),
                column("rank", DataType::Int64, false),
            ],
            &["id"],
            vec![index("score_rank", &["score", "rank"], &[])],
            vec![
                Arc::new(Int64Array::from(vec![1, 2, 3])),
                Arc::new(Float64Array::from(vec![-0.0, 0.0, 1.0])),
                Arc::new(Int64Array::from(vec![2, 1, 0])),
            ],
        )
        .await;
        fixture
            .check("SELECT rank FROM orders WHERE score = 0.0 ORDER BY rank LIMIT 2")
            .await;
    }

    /// Builds a table whose index key columns repeat values, with a lexicographic index on each of
    /// `s`, `d32`, and `u` and a z-order index on `(zx, u)`.
    async fn sortable_orders(nullable_key: bool) -> Fixture {
        Fixture::new(
            vec![
                column("id", DataType::Int64, nullable_key),
                column("s", DataType::Utf8, false),
                column("d32", DataType::Date32, false),
                column("u", DataType::UInt64, false),
                column("zx", DataType::Int64, false),
                column("payload", DataType::Utf8, false),
            ],
            &["id"],
            vec![
                index("ix_s", &["s"], &[]),
                index("ix_d32", &["d32"], &[]),
                index("ix_u", &["u"], &[]),
                IndexSpec::z_order("ix_z", vec!["zx".into(), "u".into()]).unwrap(),
            ],
            vec![
                Arc::new(Int64Array::from_iter_values(0..12)),
                Arc::new(StringArray::from(vec![
                    "b", "a", "c", "a", "b", "d", "a", "c", "e", "b", "a", "f",
                ])),
                Arc::new(Date32Array::from(vec![3, 1, 2, 1, 3, 5, 4, 4, 0, 2, 6, 1])),
                Arc::new(UInt64Array::from(vec![9, 3, 3, 7, 1, 9, 5, 5, 2, 8, 3, 0])),
                Arc::new(Int64Array::from(vec![4, 2, 2, 8, 6, 4, 0, 0, 1, 7, 3, 5])),
                Arc::new(StringArray::from(
                    (0..12).map(|i| format!("p{i}")).collect::<Vec<_>>(),
                )),
            ],
        )
        .await
    }

    /// A sort on the key of a covering index reads that index in key order when the scan has
    /// no filter, so a limit reads only the rows it returns.
    #[tokio::test]
    async fn unfiltered_sort_reads_a_covering_index_in_key_order() {
        let fixture = sortable_orders(false).await;
        for (sql, index, forward, limit) in [
            ("SELECT s FROM orders ORDER BY s LIMIT 7", 0, true, Some(7)),
            (
                "SELECT s FROM orders ORDER BY s DESC LIMIT 7",
                0,
                false,
                Some(7),
            ),
            (
                "SELECT s, id FROM orders ORDER BY s, id LIMIT 4",
                0,
                true,
                Some(4),
            ),
            (
                "SELECT id, s FROM orders ORDER BY s DESC, id DESC LIMIT 4",
                0,
                false,
                Some(4),
            ),
            (
                "SELECT d32 FROM orders ORDER BY d32 LIMIT 5",
                1,
                true,
                Some(5),
            ),
            (
                "SELECT u FROM orders ORDER BY u DESC LIMIT 3",
                2,
                false,
                Some(3),
            ),
            ("SELECT s FROM orders ORDER BY s", 0, true, None),
        ] {
            let (scan, rendered) = fixture.scan(sql).await;

            // The plan reads the index in its key order with no sort and keeps the limit.
            assert!(
                !rendered.contains("SortExec"),
                "{sql} must plan no sort\n{rendered}"
            );
            assert_eq!(
                scan.plan.index.as_ref().map(|plan| plan.spec_idx),
                Some(index),
                "{sql} must read the index that holds its order\n{rendered}"
            );
            assert_eq!(scan.fetch, limit, "{sql} must carry its limit\n{rendered}");

            // The Store sees one range request on that index, limited to the query's limit if any.
            let requests = fixture.check(sql).await;
            assert!(
                matches!(
                    requests.as_slice(),
                    [Request::Range { start, forward: actual, limit: entries, .. }]
                    if fixture.index_matches(index, start)
                        && *actual == forward
                        && limit.is_none_or(|limit| limit == *entries)
                ),
                "{sql} must send one limited index range request, got {:?}",
                shape(&requests)
            );
        }
    }

    /// A scan keeps its access path when no index can serve the sort or when its rows are
    /// already chosen by a key constraint, a filter, or a limit.
    #[tokio::test]
    async fn sort_keeps_the_access_path_an_index_cannot_replace() {
        let fixture = sortable_orders(false).await;
        for (sql, mode) in [
            // The index lacks a projected column.
            (
                "SELECT s, payload FROM orders ORDER BY s LIMIT 3",
                "primary_key",
            ),
            // A z-order key does not sort by its first column.
            ("SELECT zx FROM orders ORDER BY zx LIMIT 3", "primary_key"),
            // The index key cannot serve mixed directions.
            (
                "SELECT s, id FROM orders ORDER BY s, id DESC LIMIT 3",
                "primary_key",
            ),
            // Key constraints already chose the rows to read. The primary-key range alone
            // enforces the first one, so its rows must come from that range.
            (
                "SELECT s, id FROM orders WHERE id >= 3 ORDER BY s, id LIMIT 2",
                "primary_key",
            ),
            (
                "SELECT s FROM orders WHERE u = 3 ORDER BY s LIMIT 2",
                "secondary_index(ix_u, lexicographic)",
            ),
            // A filter is evaluated on every row before the sort.
            (
                "SELECT s FROM orders WHERE upper(s) <> 'A' ORDER BY s LIMIT 2",
                "primary_key",
            ),
        ] {
            let (_, rendered) = fixture.scan(sql).await;
            assert!(
                rendered.contains("SortExec") && rendered.contains(&format!("mode={mode}, ")),
                "{sql} must sort rows read through {mode}\n{rendered}"
            );
            fixture.check(sql).await;
        }

        // The inner limit takes the first five rows in primary-key order. SQL allows any five, so
        // the result is compared with those five and not with the reference table.
        let sql = "SELECT s FROM (SELECT s FROM orders LIMIT 5) ORDER BY s";
        let (scan, rendered) = fixture.scan(sql).await;
        assert!(
            rendered.contains("SortExec") && scan.plan.index.is_none() && scan.fetch == Some(5),
            "a scan with a fetch must keep its access path\n{rendered}"
        );
        assert_eq!(
            values(fixture.context.datafusion(), sql).await.unwrap(),
            ["a", "a", "b", "b", "c"].map(|s| vec![ScalarValue::Utf8(Some(s.into()))]),
            "{sql}"
        );

        // A key column declared nullable gives the index no proven order.
        let fixture = sortable_orders(true).await;
        let sql = "SELECT s FROM orders ORDER BY s LIMIT 7";
        let (_, rendered) = fixture.scan(sql).await;
        assert!(
            rendered.contains("SortExec") && rendered.contains("mode=primary_key, "),
            "a nullable key column must keep the sort\n{rendered}"
        );
        fixture.check(sql).await;
    }

    #[tokio::test]
    async fn table_registration_checks_minimum_key_fit_against_namespace_capacity() {
        let client = StoreClient::new("http://127.0.0.1:1");
        let declare = |prefix_len: usize,
                       cols: Vec<TableColumnConfig>,
                       pk: &[&str],
                       indexes: Vec<IndexSpec>| {
            let prefix = StoreKeyPrefix::new(vec![42u8; prefix_len]).unwrap();
            KvSchema::new(client.clone().prefixed(prefix)).table(
                "orders",
                cols,
                pk.iter().map(|c| (*c).to_string()).collect(),
                indexes,
            )
        };

        // 254-byte namespace leaves 0 logical bytes: cannot hold the 1-byte family prefix.
        assert!(matches!(
            declare(
                MAX_KEY_LEN,
                vec![column("id", DataType::Int64, false)],
                &["id"],
                vec![],
            ),
            Err(DataFusionError::Plan(_))
        ));

        // Int64 PK requires 1 + 8 = 9 logical bytes: 245-byte prefix fits, 246-byte fails.
        assert!(declare(
            MAX_KEY_LEN - 9,
            vec![column("id", DataType::Int64, false)],
            &["id"],
            vec![],
        )
        .is_ok());
        assert!(matches!(
            declare(
                MAX_KEY_LEN - 8,
                vec![column("id", DataType::Int64, false)],
                &["id"],
                vec![],
            ),
            Err(DataFusionError::Plan(_))
        ));

        // Utf8 requires 1 byte (terminator), FixedSizeBinary(0) requires 0 bytes.
        assert!(declare(
            MAX_KEY_LEN - 2,
            vec![column("k", DataType::Utf8, false)],
            &["k"],
            vec![],
        )
        .is_ok());
        assert!(declare(
            MAX_KEY_LEN - 9,
            vec![
                column("id", DataType::Int64, false),
                column("tag", DataType::FixedSizeBinary(0), false),
            ],
            &["id"],
            vec![index("ix_tag", &["tag"], &[])],
        )
        .is_ok());

        // Index on Utf8 adds 1 minimum byte (1 + 1 + 8 = 10 > 9): base fits, index fails.
        assert!(matches!(
            declare(
                MAX_KEY_LEN - 9,
                vec![
                    column("id", DataType::Int64, false),
                    column("s", DataType::Utf8, false),
                ],
                &["id"],
                vec![index("ix_s", &["s"], &[])],
            ),
            Err(DataFusionError::Plan(_))
        ));
        assert!(declare(
            MAX_KEY_LEN - 10,
            vec![
                column("id", DataType::Int64, false),
                column("s", DataType::Utf8, false),
            ],
            &["id"],
            vec![index("ix_s", &["s"], &[])],
        )
        .is_ok());

        // Oversized PK point literal yields Inexact(0) statistics under the namespace capacity.
        let prefix = StoreKeyPrefix::new(vec![42u8; MAX_KEY_LEN - 5]).unwrap();
        let schema = KvSchema::new(client.prefixed(prefix))
            .table(
                "items",
                vec![column("k", DataType::Utf8, false)],
                vec!["k".to_string()],
                vec![],
            )
            .unwrap();
        let context = SqlContext::new(schema.store().clone());
        context.register_schema(schema).unwrap();
        let plan = context
            .datafusion()
            .sql("SELECT k FROM items WHERE k = 'too-long-for-namespace'")
            .await
            .unwrap()
            .create_physical_plan()
            .await
            .unwrap();
        assert_eq!(
            StatisticsContext::new()
                .compute(plan.as_ref(), &StatisticsArgs::new())
                .unwrap()
                .num_rows,
            Precision::Inexact(0)
        );
    }

    #[tokio::test]
    async fn partial_primary_key_ranges_respect_namespace_capacity() {
        let near_limit = "n".repeat(233);
        let fixture = Fixture::new(
            vec![
                column("tenant", DataType::Utf8, false),
                column("version", DataType::Int64, false),
            ],
            &["tenant", "version"],
            vec![],
            vec![
                Arc::new(StringArray::from(vec!["a", "b", near_limit.as_str()])),
                Arc::new(Int64Array::from(vec![1, 1, 1])),
            ],
        )
        .await;
        let too_long = "x".repeat(fixture.prefix.max_logical_key_len());
        let escaped_too_long = "\u{1}".repeat(122);
        for predicate in [
            format!("tenant IN ('a', '{too_long}')"),
            format!("tenant IN ('a', '{escaped_too_long}')"),
            format!("tenant IN ('{too_long}', '{too_long}y')"),
            format!("tenant = '{too_long}'"),
            format!("tenant IN ('a', '{near_limit}', '{too_long}')"),
            format!("tenant = '{near_limit}'"),
        ] {
            for projection in ["tenant, version", "COUNT(*)"] {
                fixture
                    .check(&format!(
                        "SELECT {projection} FROM orders WHERE {predicate} ORDER BY 1"
                    ))
                    .await;
            }
            fixture
            .check(&format!(
                "SELECT tenant, COUNT(*) FROM orders WHERE {predicate} GROUP BY tenant ORDER BY tenant"
            ))
            .await;
        }

        // A scan with no key range or point to read checks no rows, even though it holds a
        // filter the keys cannot enforce.
        for (keys, mode) in [
            (format!("tenant = '{too_long}'"), "primary_key"),
            (
                format!("tenant = '{too_long}' AND version = 1"),
                "primary_key_points",
            ),
        ] {
            let sql = format!("SELECT tenant FROM orders WHERE {keys} AND version % 2 = 1");
            fixture.check(&sql).await;
            let (scan, rendered) = fixture.scan(&sql).await;
            assert!(
                scan.filter.is_some()
                    && rendered.contains(&format!("mode={mode}, "))
                    && rendered.contains("exact=false, row_recheck=false, ranges=0, "),
                "a scan that reads nothing must report no row check\n{rendered}"
            );
        }
    }

    /// An index range whose lower bound is longer than any key of the namespace is not read. A
    /// listed value too long for an index key of the namespace, but within the Store's key
    /// limit, has no range, and the other values keep theirs. A listed value past the Store's
    /// key limit leaves the index unused.
    #[tokio::test]
    async fn index_ranges_respect_namespace_capacity() {
        // An index key holds the family byte, the name with its terminator, and the 8-byte id.
        // The longest name is the longest that still fits a key of this namespace.
        let longest = "n".repeat(233);
        let fixture = Fixture::new(
            vec![
                column("id", DataType::Int64, false),
                column("name", DataType::Utf8, false),
            ],
            &["id"],
            vec![index("name", &["name"], &[])],
            vec![
                Arc::new(Int64Array::from(vec![1, 2, 3])),
                Arc::new(StringArray::from(vec!["a", longest.as_str(), "b"])),
            ],
        )
        .await;
        assert_eq!(1 + 234 + 8, fixture.prefix.max_logical_key_len());
        let too_long = "x".repeat(234);
        let longer = "y".repeat(240);
        let past_store = "z".repeat(245);
        for (predicate, indexed) in [
            (format!("name IN ('a', '{too_long}')"), true),
            (
                format!("name IN ('{longer}', 'b', '{too_long}', 'a')"),
                true,
            ),
            (format!("name IN ('a', '{longest}')"), true),
            (format!("name = '{longest}'"), true),
            (format!("name = '{too_long}'"), false),
            (format!("name IN ('{too_long}', '{longer}')"), false),
            (format!("name IN ('a', '{past_store}')"), false),
        ] {
            let sql = format!("SELECT id FROM orders WHERE {predicate} ORDER BY id");
            fixture.check(&sql).await;
            let (scan, _) = fixture.scan(&sql).await;
            assert_eq!(
                scan.plan.index.is_some(),
                indexed,
                "an index is read exactly when a listed value fits a key of the namespace and \
                 none passes the Store's key limit: {sql}"
            );
            fixture
                .check(&format!("SELECT COUNT(*) FROM orders WHERE {predicate}"))
                .await;
        }
    }

    /// A range that is not read can contain stored keys. Its bounds order whole keys, so a row
    /// whose first key column lies strictly between theirs is inside it whatever its name. Such
    /// a row either fails the predicate or also lies in the range of its own name, which is
    /// read.
    #[tokio::test]
    async fn an_index_range_that_is_not_read_loses_no_matching_row() {
        let fixture = Fixture::new(
            vec![
                column("id", DataType::Int64, false),
                column("a", DataType::Int64, false),
                column("name", DataType::Utf8, false),
            ],
            &["id"],
            vec![index("a_name", &["a", "name"], &[])],
            vec![
                Arc::new(Int64Array::from(vec![1, 2, 3])),
                Arc::new(Int64Array::from(vec![2, 2, 5])),
                Arc::new(StringArray::from(vec!["n", "m", "n"])),
            ],
        )
        .await;

        // An index key holds the family byte, the 8-byte a, the name with its terminator, and
        // the 8-byte id, so this name is one byte too long for a key of this namespace.
        let too_long = "x".repeat(226);
        assert_eq!(1 + 8 + 226 + 8, fixture.prefix.max_logical_key_len());
        for (predicate, indexed) in [
            (format!("a BETWEEN 1 AND 3 AND name = '{too_long}'"), false),
            (
                format!("a BETWEEN 1 AND 3 AND name IN ('n', '{too_long}')"),
                true,
            ),
        ] {
            let sql = format!("SELECT id FROM orders WHERE {predicate} ORDER BY id");
            fixture.check(&sql).await;
            let (scan, _) = fixture.scan(&sql).await;
            assert_eq!(scan.plan.index.is_some(), indexed, "{sql}");
            fixture
                .check(&format!("SELECT COUNT(*) FROM orders WHERE {predicate}"))
                .await;
        }
    }

    /// Cached column requirements and index ranges agree with the optimized scan inputs.
    #[tokio::test]
    async fn optimized_scan_keeps_the_plan_its_inputs_give() {
        // Both indexes cover amount, while payload requires a base-row lookup.
        let fixture = Fixture::new(
            vec![
                column("id", DataType::Int64, false),
                column("status", DataType::Utf8, false),
                column("amount", DataType::Int64, false),
                column("payload", DataType::Utf8, false),
            ],
            &["id"],
            vec![
                index("status_idx", &["status"], &["amount"]),
                index("status_amount_idx", &["status", "amount"], &[]),
            ],
            vec![
                Arc::new(Int64Array::from((0..8).collect::<Vec<i64>>())),
                Arc::new(StringArray::from(vec![
                    "a", "b", "c", "a", "b", "c", "a", "b",
                ])),
                Arc::new(Int64Array::from(vec![5, 3, 8, 1, 9, 2, 7, 4])),
                Arc::new(StringArray::from(
                    (0..8).map(|i| format!("p{i}")).collect::<Vec<_>>(),
                )),
            ],
        )
        .await;

        // Exercise both key paths with residual filters, ordering, and limits. A covering index
        // whose range bounds enforce the predicate needs no row filter.
        for (sql, uses_index, filtered) in [
            ("SELECT * FROM orders", false, false),
            (
                "SELECT id, amount FROM orders WHERE status IN ('a', 'b') AND amount > 2 ORDER BY id",
                true,
                false,
            ),
            (
                "SELECT payload FROM orders WHERE status IN ('a', 'c') AND amount % 2 = 1 ORDER BY id",
                true,
                true,
            ),
            (
                "SELECT id, amount FROM orders WHERE status = 'a' AND payload <> 'p0' ORDER BY id",
                true,
                true,
            ),
            (
                "SELECT id, amount FROM orders WHERE status = 'a' ORDER BY amount DESC LIMIT 2",
                true,
                false,
            ),
            ("SELECT payload FROM orders WHERE id >= 2 AND id < 6", false, false),
            (
                "SELECT payload FROM orders WHERE id >= 2 AND payload <> 'p3' ORDER BY id LIMIT 3",
                false,
                true,
            ),
        ] {
            // Each query must match the reference results and plan the expected key path
            // and row filter.
            fixture.check(sql).await;
            let mut plan = fixture
                .context
                .datafusion()
                .sql(sql)
                .await
                .unwrap()
                .create_physical_plan()
                .await
                .unwrap();
            while let Some(child) = plan.children().first() {
                plan = (*child).clone();
            }
            let scan = plan
                .downcast_ref::<KvScanExec>()
                .expect("optimized plan must end in a KV scan");
            assert_eq!(scan.plan.index.is_some(), uses_index, "{sql}");
            assert_eq!(scan.filter.is_some(), filtered, "{sql}");

            // Required columns and index ranges must agree with the optimized scan
            // schema and residual filter.
            let projection = plan
                .schema()
                .fields()
                .iter()
                .map(|field| scan.model.columns_by_name[field.name()])
                .collect();
            let mut access = ScanAccessPlan::new(&scan.model, &Some(projection), &scan.predicate);
            if let Some(filter) = &scan.filter {
                for (required, filter_required) in access
                    .required_pk_mask
                    .iter_mut()
                    .zip(&filter.access.required_pk_mask)
                {
                    *required |= filter_required;
                }
                for (required, filter_required) in access
                    .required_non_pk_columns
                    .iter_mut()
                    .zip(&filter.access.required_non_pk_columns)
                {
                    *required |= filter_required;
                }
            }
            assert_eq!(
                access.required_pk_mask, scan.plan.access.required_pk_mask,
                "{sql}"
            );
            assert_eq!(
                access.required_non_pk_columns, scan.plan.access.required_non_pk_columns,
                "{sql}"
            );
            let fresh = scan
                .predicate
                .choose_index_plan(&scan.model, &scan.index_specs, &access);
            assert_eq!(
                scan.plan
                    .index
                    .as_ref()
                    .map(|plan| (plan.spec_idx, plan.ranges.clone())),
                fresh.map(|plan| (plan.spec_idx, plan.ranges)),
                "{sql}"
            );
        }
    }

    /// A primary-key prefix constraint keeps the qualifying index plan and is enforced by its key.
    #[tokio::test]
    async fn primary_key_prefix_keeps_qualifying_index_plan() {
        // Fixing tenant leaves order_id unconstrained, so the index remains eligible. Within
        // each tenant, the index orders by created and the primary key orders by order_id.
        let fixture = Fixture::new(
            vec![
                column("tenant", DataType::Int64, false),
                column("order_id", DataType::Int64, false),
                column("created", DataType::Int64, false),
                column("payload", DataType::Int64, false),
            ],
            &["tenant", "order_id"],
            vec![index("tenant_created", &["tenant", "created"], &[])],
            vec![
                Arc::new(Int64Array::from(vec![5, 5, 5, 5, 6, 6])),
                Arc::new(Int64Array::from(vec![1, 2, 3, 4, 1, 2])),
                Arc::new(Int64Array::from(vec![40, 10, 30, 20, 50, 60])),
                Arc::new(Int64Array::from(vec![100, 200, 300, 400, 500, 600])),
            ],
        )
        .await;

        // The covering index supplies both projected columns in the requested order, and
        // its leading key column enforces the tenant constraint. Results must match
        // DataFusion with exactly one reverse index range read limited to the two rows.
        let sql =
            "SELECT order_id, created FROM orders WHERE tenant = 5 ORDER BY created DESC LIMIT 2";
        let requests = fixture.check(sql).await;
        assert!(
            matches!(requests.as_slice(), [Request::Range { start, forward: false, limit: 2, .. }] if fixture.index_matches(0, start)),
            "the query must use exactly one reverse index range read of two rows, got {requests:?}"
        );
        assert_eq!(fixture.rows.returned_rows.load(Ordering::SeqCst), 2);

        // The leaf scan must keep the index plan with the reversed direction and the limit.
        let mut plan = fixture
            .context
            .datafusion()
            .sql(sql)
            .await
            .unwrap()
            .create_physical_plan()
            .await
            .unwrap();
        while let Some(child) = plan.children().first() {
            plan = (*child).clone();
        }
        let scan = plan.downcast_ref::<KvScanExec>().unwrap();
        assert_eq!(scan.plan.index.as_ref().map(|plan| plan.spec_idx), Some(0));
        assert_eq!(scan.direction, Some(RangeMode::Reverse));
        assert_eq!(scan.fetch, Some(2));
    }

    /// Index ranges share one budget for accepted rows.
    #[tokio::test]
    async fn limit_spans_distinct_index_ranges() {
        // Varying the cover columns exercises both covering scans and base row lookups.
        for covering in [false, true] {
            // Two rows per tag let the query cross a range boundary before reaching the limit.
            let cover: &[&str] = if covering { &["amount"] } else { &[] };
            let fixture = Fixture::new(
                vec![
                    column("id", DataType::Int64, false),
                    column("tag", DataType::Int64, false),
                    column("amount", DataType::Int64, false),
                ],
                &["id"],
                vec![index("tag", &["tag"], cover)],
                vec![
                    Arc::new(Int64Array::from(vec![0, 1, 2, 3])),
                    Arc::new(Int64Array::from(vec![7, 7, 9, 9])),
                    Arc::new(Int64Array::from(vec![10, 20, 30, 40])),
                ],
            )
            .await;

            // The IN list must yield two index ranges with the configured coverage.
            let scan = KvScanExec::try_new(
                &fixture.table,
                &fixture.context.datafusion().state(),
                Some(&vec![2]),
                &[in_list(col("tag"), vec![lit(7i64), lit(9i64)], false)],
                Some(3),
            )
            .unwrap();
            let plan = scan.plan.index.as_ref().unwrap();
            assert_eq!(plan.ranges.len(), 2);
            assert_eq!(
                scan.plan
                    .access
                    .index_covers_required_non_pk(&scan.index_specs[plan.spec_idx]),
                covering,
            );

            // The scan itself must emit exactly three amounts. The second range must contribute
            // only its first row.
            let batches = scan
                .execute(0, fixture.context.datafusion().task_ctx())
                .unwrap()
                .try_collect::<Vec<_>>()
                .await
                .unwrap();
            let amounts = batches.iter().flat_map(|batch| {
                batch
                    .column(0)
                    .as_any()
                    .downcast_ref::<Int64Array>()
                    .unwrap()
                    .values()
                    .iter()
                    .copied()
            });
            assert!(amounts.eq([10, 20, 30]));
        }
    }

    /// Builds a table whose rows all carry tag 7, so the tag index range holds every row.
    async fn tagged_orders(count: i64) -> Fixture {
        Fixture::new(
            vec![
                column("id", DataType::Int64, false),
                column("tag", DataType::Int64, false),
                column("amount", DataType::Int64, false),
            ],
            &["id"],
            vec![index("tag", &["tag"], &[])],
            vec![
                Arc::new(Int64Array::from_iter_values(0..count)),
                Arc::new(Int64Array::from(vec![7; count as usize])),
                Arc::new(Int64Array::from_iter_values((0..count).map(|id| id * 10))),
            ],
        )
        .await
    }

    /// An index lookup serves an order its key holds, and reads only the rows the limit needs.
    #[tokio::test]
    async fn ordered_index_lookup_reads_only_the_requested_prefix() {
        let fixture = Fixture::new(
            vec![
                column("id", DataType::Int64, false),
                column("tag", DataType::Int64, false),
                column("height", DataType::Int64, false),
                column("amount", DataType::Int64, false),
            ],
            &["id"],
            vec![index("tag_height", &["tag", "height"], &[])],
            vec![
                Arc::new(Int64Array::from(vec![1, 2, 3, 4, 5, 6])),
                Arc::new(Int64Array::from(vec![7, 7, 7, 7, 7, 8])),
                Arc::new(Int64Array::from(vec![30, 10, 30, 10, 20, 99])),
                Arc::new(Int64Array::from(vec![11, 22, 33, 44, 55, 66])),
            ],
        )
        .await;

        // The index breaks height ties by id. The test Store returns GetMany entries backwards,
        // so the lookup must restore index order.
        for (order, forward, offset) in
            [("height, id", true, 1), ("height DESC, id DESC", false, 0)]
        {
            let sql = format!(
                "SELECT amount, height, id FROM orders WHERE tag = 7 ORDER BY {order} LIMIT 2 OFFSET {offset}"
            );
            let requests = fixture.check(&sql).await;
            let count = 2 + offset;
            assert_eq!(shape(&requests), [("Range", count), ("GetMany", count)]);
            assert!(
                matches!(&requests[0], Request::Range { start, forward: actual, .. }
                if *actual == forward && fixture.index_matches(0, start))
            );
        }

        // Without a limit the scan reads what it would read under a sort, already in order.
        let sql = "SELECT * FROM orders WHERE tag = 7 ORDER BY height DESC, id DESC";
        let requests = fixture.check(sql).await;
        assert_eq!(shape(&requests), [("Range", usize::MAX), ("GetMany", 5)]);
        let (_, plan) = fixture.scan(sql).await;
        assert!(!plan.contains("SortExec"), "{plan}");

        // Mixed directions, a residual predicate, and several ranges keep the sort and the
        // unlimited reads. A lookup reads several ranges in ascending order, so without the
        // sort the last query would return tag 7 before tag 8.
        for (predicate, order, reads) in [
            ("tag = 7", "height DESC, id", vec![5]),
            ("tag = 7 AND amount > 22", "height DESC, id DESC", vec![5]),
            (
                "tag IN (7, 8)",
                "tag DESC, height DESC, id DESC",
                vec![5, 1],
            ),
        ] {
            let sql = format!("SELECT * FROM orders WHERE {predicate} ORDER BY {order} LIMIT 2");
            let requests = fixture.check(&sql).await;
            let expected = reads
                .into_iter()
                .flat_map(|keys| [("Range", usize::MAX), ("GetMany", keys)])
                .collect::<Vec<_>>();
            assert_eq!(shape(&requests), expected, "{sql}");
            let (_, plan) = fixture.scan(&sql).await;
            assert!(plan.contains("SortExec"), "{sql}\n{plan}");
        }

        // An inner limit has already chosen its rows, so the outer sort stays.
        let (_, plan) = fixture
            .scan("SELECT * FROM (SELECT * FROM orders WHERE tag = 7 LIMIT 3) t ORDER BY height DESC LIMIT 2")
            .await;
        assert!(plan.contains("SortExec"), "{plan}");
    }

    /// An index lookup whose key enforces the predicate asks the Store for the entries and
    /// base rows the limit needs.
    #[tokio::test]
    async fn limit_through_a_non_covering_index_fetches_only_the_limit() {
        let fixture = tagged_orders(200).await;
        for limit in [1, 3] {
            let requests = fixture
                .check(&format!("SELECT * FROM orders WHERE tag = 7 LIMIT {limit}"))
                .await;
            assert_eq!(
                shape(&requests),
                [("Range", limit), ("GetMany", limit)],
                "LIMIT {limit} must read {limit} index entries and {limit} base rows"
            );
            assert!(
                matches!(
                    &requests[0],
                    Request::Range { start, .. } if fixture.index_matches(0, start)
                ),
                "the range read must target the tag index"
            );
        }

        // The index key cannot enforce a predicate on amount, so any entry may be rejected. The
        // lookup must keep reading the range without a limit and fetching full batches.
        for predicate in ["amount >= 20", "amount % 20 = 10"] {
            let requests = fixture
                .check(&format!(
                    "SELECT * FROM orders WHERE tag = 7 AND {predicate} LIMIT 1"
                ))
                .await;
            assert_eq!(
                shape(&requests),
                [
                    ("Range", usize::MAX),
                    ("GetMany", super::MIN_FETCH_BATCH_ROWS.get())
                ],
                "{predicate} must keep an unlimited index read and full lookup batches"
            );
        }
    }

    /// Index entries that yield no row cost a bounded number of requests under a limit.
    #[tokio::test]
    async fn limit_through_an_index_stays_bounded_when_entries_yield_no_rows() {
        // Missing entries precede the stored rows and one follows them.
        let fixture = tagged_orders(200).await;
        let stale = 100;
        let missing = RecordBatch::try_new(
            fixture.table.model.schema.clone(),
            vec![
                Arc::new(Int64Array::from_iter_values((-stale..0).chain([200]))),
                Arc::new(Int64Array::from(vec![7; stale as usize + 1])),
                Arc::new(Int64Array::from(vec![0; stale as usize + 1])),
            ],
        )
        .unwrap();
        let entries = crate::writer::encode_insert_entries(
            &missing,
            &fixture.table.model,
            &fixture.table.index_specs,
        )
        .unwrap();
        fixture.rows.values.lock().unwrap().extend(
            entries
                .into_iter()
                .filter(|(key, _)| !fixture.table.model.primary_key_prefix.matches(key))
                .map(|(key, value)| (fixture.prefix.encode_key(&key).unwrap(), value)),
        );

        // The first entry disproves that each entry yields a row. The lookup must then read
        // the rest of the range in full batches and still return the first stored row.
        let requests = fixture
            .check("SELECT * FROM orders WHERE tag = 7 LIMIT 1")
            .await;
        assert_eq!(
            shape(&requests),
            [
                ("Range", 1),
                ("GetMany", 1),
                ("Range", usize::MAX),
                ("GetMany", super::MIN_FETCH_BATCH_ROWS.get()),
                ("GetMany", super::MIN_FETCH_BATCH_ROWS.get()),
            ],
            "entries without rows must not each cost a request"
        );

        // In reverse the missing entry uses one of the two requested slots. The scan must
        // resume below the last key it read, or it would return id 199 twice.
        let requests = fixture
            .check("SELECT * FROM orders WHERE tag = 7 ORDER BY id DESC LIMIT 2")
            .await;
        assert_eq!(
            shape(&requests),
            [
                ("Range", 2),
                ("GetMany", 2),
                ("Range", usize::MAX),
                ("GetMany", super::MIN_FETCH_BATCH_ROWS.get()),
            ]
        );
        assert!(matches!(
            &requests[2],
            Request::Range { forward: false, .. }
        ));
    }

    /// An index range that runs out before the limit leaves its requests sized, so the next
    /// range asks only for the rows the limit still needs.
    #[tokio::test]
    async fn an_index_range_that_runs_out_keeps_limit_sizing() {
        // Tag 7 has one row and tag 9 has four, so the first range ends short of the limit.
        let fixture = Fixture::new(
            vec![
                column("id", DataType::Int64, false),
                column("tag", DataType::Int64, false),
                column("amount", DataType::Int64, false),
            ],
            &["id"],
            vec![index("tag", &["tag"], &[])],
            vec![
                Arc::new(Int64Array::from(vec![0, 1, 2, 3, 4])),
                Arc::new(Int64Array::from(vec![7, 9, 9, 9, 9])),
                Arc::new(Int64Array::from(vec![0, 10, 20, 30, 40])),
            ],
        )
        .await;

        // The second range must ask for the two rows the first one left.
        let requests = fixture
            .check("SELECT * FROM orders WHERE tag IN (7, 9) LIMIT 3")
            .await;
        assert_eq!(
            shape(&requests),
            [("Range", 3), ("GetMany", 1), ("Range", 2), ("GetMany", 2)],
            "a range that runs out must not stop sizing requests by the limit"
        );
    }

    /// A range request carries the limit only when the range bounds enforce the whole
    /// predicate. Otherwise entries the key check rejects would each use up a request.
    #[tokio::test]
    async fn index_range_limits_require_bounds_that_enforce_the_predicate() {
        // Every row has tag 7, so each query reads one range of the tag index in (a, b) order.
        // Two rows share each value of a.
        let rows = 200;
        let fixture = |indexes| {
            Fixture::new(
                vec![
                    column("a", DataType::Int64, false),
                    column("b", DataType::Int64, false),
                    column("tag", DataType::Int64, false),
                    column("payload", DataType::Int64, false),
                ],
                &["a", "b"],
                indexes,
                vec![
                    Arc::new(Int64Array::from_iter_values((0..rows).map(|row| row / 2))),
                    Arc::new(Int64Array::from_iter_values(0..rows)),
                    Arc::new(Int64Array::from(vec![7; rows as usize])),
                    Arc::new(Int64Array::from_iter_values(0..rows)),
                ],
            )
        };

        // The bounds of a (tag, a, b) range fix tag, then bound a, and bound b only once a is
        // fixed. A constraint they cannot enforce leaves the range unlimited.
        let by_tag = fixture(vec![index("tag", &["tag"], &[])]).await;

        // Its key repeats a before the primary-key suffix (a, b).
        let by_tag_a = fixture(vec![index("tag_a", &["tag", "a"], &[])]).await;
        for (fixture, predicate, exact) in [
            (&by_tag, "b IN (150, 190)", false),
            (&by_tag, "b >= 150", false),
            (&by_tag, "a >= 75", true),
            (&by_tag, "a = 3 AND b >= 7", true),
            (&by_tag_a, "a IN (3, 5) AND b >= 7", true),
            (&by_tag_a, "a >= 3 AND b >= 7", false),
        ] {
            // The index covers the first projection and needs base rows for the second.
            for (columns, lookup) in [("a, b, tag", false), ("a, b, tag, payload", true)] {
                let sql =
                    format!("SELECT {columns} FROM orders WHERE tag = 7 AND {predicate} LIMIT 1");
                let requests = shape(&fixture.check(&sql).await);
                let range = ("Range", if exact { 1 } else { usize::MAX });
                assert_eq!(
                    (requests.len(), requests[0]),
                    (1 + usize::from(lookup), range),
                    "{sql} must send one range request, limited only when exact"
                );
                assert!(
                    !lookup || matches!(requests[1], ("GetMany", keys) if !exact || keys == 1),
                    "{sql} must look up the rows of one range request, got {requests:?}"
                );
                let (scan, rendered) = fixture.scan(&sql).await;
                let row_recheck = !exact || lookup;
                assert!(
                    scan.plan.index.is_some()
                        && scan.filter.is_some() == row_recheck
                        && rendered
                            .contains(&format!("exact={exact}, row_recheck={row_recheck}, ")),
                    "{sql} must plan an index scan with exact={exact} that checks rows unless \
                     it is exact and covering\n{rendered}"
                );
            }
        }
    }

    /// A membership value of another width than its fixed-size binary column matches no row,
    /// whichever key the scan reads. A caller of the table provider can pass such a value without
    /// the casts that SQL planning adds.
    #[tokio::test]
    async fn binary_members_of_another_width_match_no_row() {
        use datafusion::{arrow::array::AsArray, catalog::TableProvider};

        let binary = |bytes: &[u8]| lit(ScalarValue::Binary(Some(bytes.to_vec())));
        let codes = [[1, 0], [2, 3], [1, 0], [2, 3]];
        let ids = |names: [&str; 4]| -> ArrayRef { Arc::new(StringArray::from(names.to_vec())) };
        let code_column = || -> ArrayRef {
            Arc::new(FixedSizeBinaryArray::try_from_iter(codes.into_iter()).unwrap())
        };

        // The first table reads a covering index on code, whose text primary key leaves the
        // range bounds as the only check. The second has code in its primary key. The members
        // that can match still select the key ranges, so the first table keeps its index.
        for (primary_key, indexes) in [
            (&["id"][..], vec![index("code", &["code"], &[])]),
            (&["code", "id"][..], vec![]),
        ] {
            let fixture = Fixture::new(
                vec![
                    column("id", DataType::Utf8, false),
                    column("code", DataType::FixedSizeBinary(2), false),
                ],
                primary_key,
                indexes,
                vec![ids(["bad", "good", "worse", "better"]), code_column()],
            )
            .await;
            for (members, expected) in [
                (vec![binary(&[1]), binary(&[2, 3])], vec!["better", "good"]),
                (
                    vec![binary(&[2, 3, 0]), binary(&[1, 0])],
                    vec!["bad", "worse"],
                ),
                (vec![binary(&[1]), binary(&[2, 3, 0])], vec![]),
            ] {
                let filter = in_list(col("code"), members, false);
                let plan = fixture
                    .table
                    .scan(
                        &fixture.context.datafusion().state(),
                        Some(&vec![0]),
                        std::slice::from_ref(&filter),
                        None,
                    )
                    .await
                    .unwrap();
                let indexed = plan
                    .downcast_ref::<KvScanExec>()
                    .is_some_and(|scan| scan.plan.index.is_some());
                assert_eq!(
                    indexed,
                    primary_key.len() == 1 && !expected.is_empty(),
                    "{filter} with primary key {primary_key:?}"
                );
                let batches = collect(plan, fixture.context.datafusion().task_ctx())
                    .await
                    .unwrap();
                let mut names: Vec<String> = batches
                    .iter()
                    .flat_map(|batch| {
                        batch
                            .column(0)
                            .as_string::<i32>()
                            .iter()
                            .map(|name| name.unwrap().to_string())
                            .collect::<Vec<_>>()
                    })
                    .collect();
                names.sort();
                assert_eq!(names, expected, "{filter} with primary key {primary_key:?}");
            }
        }
    }

    /// A fixed-size binary member of another fixed width has no common comparison type with
    /// the column, so DataFusion fails to plan the membership test. The scan leaves such a
    /// filter to physical planning, which fails the same way.
    #[tokio::test]
    async fn binary_members_of_another_fixed_width_fail_planning() {
        use datafusion::catalog::TableProvider;

        let fixture = Fixture::new(
            vec![
                column("id", DataType::Int64, false),
                column("code", DataType::FixedSizeBinary(2), false),
            ],
            &["id"],
            vec![],
            vec![
                Arc::new(Int64Array::from(vec![1])),
                Arc::new(FixedSizeBinaryArray::try_from_iter([[1, 0]].into_iter()).unwrap()),
            ],
        )
        .await;
        let fixed = |bytes: &[u8]| {
            lit(ScalarValue::FixedSizeBinary(
                bytes.len() as i32,
                Some(bytes.to_vec()),
            ))
        };
        for filter in [
            in_list(col("code"), vec![fixed(&[1])], false),
            in_list(col("code"), vec![fixed(&[1]), fixed(&[1, 0])], false),
            col("code")
                .eq(fixed(&[1]))
                .or(col("code").eq(fixed(&[1, 0]))),
        ] {
            let native = match fixture
                .native
                .table("orders")
                .await
                .unwrap()
                .filter(filter.clone())
            {
                Ok(frame) => frame.create_physical_plan().await.map(|_| ()),
                Err(error) => Err(error),
            };
            assert!(native.is_err(), "DataFusion must fail to plan {filter}");
            let scan = fixture
                .table
                .scan(
                    &fixture.context.datafusion().state(),
                    None,
                    std::slice::from_ref(&filter),
                    None,
                )
                .await;
            assert!(
                scan.is_err(),
                "the scan must fail to plan {filter} as DataFusion does"
            );
        }
    }

    /// A contradictory predicate reads nothing, so no row filter runs and an error that another
    /// conjunct would raise on a row does not occur. The filter's physical expression raises
    /// it when it is evaluated on that row.
    #[tokio::test]
    async fn a_contradiction_reads_no_rows_and_raises_no_filter_error() {
        use datafusion::{catalog::TableProvider, common::DFSchema};

        let arrays: Vec<ArrayRef> = vec![
            Arc::new(Int64Array::from(vec![1])),
            Arc::new(FixedSizeBinaryArray::try_from_iter([[1, 0]].into_iter()).unwrap()),
            Arc::new(Int64Array::from(vec![0])),
        ];
        let fixture = Fixture::new(
            vec![
                column("id", DataType::Int64, false),
                column("code", DataType::FixedSizeBinary(2), false),
                column("z", DataType::Int64, false),
            ],
            &["id"],
            vec![],
            arrays.clone(),
        )
        .await;
        let schema = fixture.table.model.schema.clone();
        let row = RecordBatch::try_new(schema.clone(), arrays).unwrap();
        let schema = DFSchema::try_from(schema).unwrap();

        // The division fails on the only row. The first filter fixes id to two values, and
        // the second lists only a binary value that is too short for the column.
        let fallible = (lit(1_i64) / col("z")).gt(lit(0_i64));
        let short = lit(ScalarValue::Binary(Some(vec![1])));
        for filter in [
            fallible
                .clone()
                .and(col("id").eq(lit(1_i64)))
                .and(col("id").eq(lit(2_i64))),
            fallible.and(in_list(col("code"), vec![short], false)),
        ] {
            let evaluated = fixture
                .native
                .create_physical_expr(filter.clone(), &schema)
                .unwrap()
                .evaluate(&row);
            assert!(
                evaluated
                    .as_ref()
                    .is_err_and(|error| error.to_string().contains("Divide by zero")),
                "evaluating {filter} on the row must raise the division: {evaluated:?}"
            );
            let plan = fixture
                .table
                .scan(
                    &fixture.context.datafusion().state(),
                    None,
                    std::slice::from_ref(&filter),
                    None,
                )
                .await
                .unwrap();
            let batches = collect(plan, fixture.context.datafusion().task_ctx())
                .await
                .unwrap();
            assert!(
                batches.iter().all(|batch| batch.num_rows() == 0),
                "{filter} must read no rows"
            );
        }
    }

    /// `row_recheck` reports whether the scan checks the rows it reads against a filter. A scan
    /// whose keys enforce the whole predicate checks no rows, except that an index scan still
    /// checks the base rows it looks up.
    #[tokio::test]
    async fn explain_reports_whether_the_scan_checks_its_rows() {
        let rows = 20;
        let fixture = Fixture::new(
            vec![
                column("a", DataType::Int64, false),
                column("b", DataType::Int64, false),
                column("tag", DataType::Int64, false),
                column("payload", DataType::Int64, false),
            ],
            &["a", "b"],
            vec![index("tag", &["tag"], &[])],
            vec![
                Arc::new(Int64Array::from_iter_values((0..rows).map(|row| row / 2))),
                Arc::new(Int64Array::from_iter_values(0..rows)),
                Arc::new(Int64Array::from_iter_values((0..rows).map(|row| row % 3))),
                Arc::new(Int64Array::from_iter_values(0..rows)),
            ],
        )
        .await;
        let by_tag = "secondary_index(tag, lexicographic)";
        for (sql, mode, exact, row_recheck) in [
            ("SELECT a, b FROM orders", "primary_key", true, false),
            (
                "SELECT a, b FROM orders WHERE a = 3",
                "primary_key",
                true,
                false,
            ),
            (
                "SELECT a, b FROM orders WHERE a = 3 AND payload >= 7",
                "primary_key",
                false,
                true,
            ),
            (
                "SELECT a, b FROM orders WHERE a = 3 AND b = 7",
                "primary_key_points",
                true,
                false,
            ),
            (
                "SELECT a, b FROM orders WHERE a = 3 AND b = 7 AND payload >= 7",
                "primary_key_points",
                false,
                true,
            ),
            // The index covers the first projection and needs base rows for the second.
            (
                "SELECT a, b, tag FROM orders WHERE tag = 2",
                by_tag,
                true,
                false,
            ),
            ("SELECT * FROM orders WHERE tag = 2", by_tag, true, true),
            (
                "SELECT a, b, tag FROM orders WHERE tag = 2 AND b >= 15",
                by_tag,
                false,
                true,
            ),
        ] {
            fixture.check(sql).await;
            let (scan, rendered) = fixture.scan(sql).await;
            assert!(
                rendered.contains(&format!("mode={mode}, "))
                    && rendered.contains(&format!("exact={exact}, row_recheck={row_recheck}, ")),
                "{sql} must report mode={mode}, exact={exact}, row_recheck={row_recheck}\n{rendered}"
            );
            assert_eq!(
                scan.filter.is_some(),
                row_recheck,
                "{sql} must report the row filter it runs"
            );
        }
    }

    /// A covering index scan whose range bounds enforce the predicate returns the entries it
    /// reads without a row filter, for every kind of index key column. A bound the ranges
    /// cannot enforce keeps the filter.
    #[tokio::test]
    async fn exact_covering_index_scans_match_datafusion_without_a_row_filter() {
        use datafusion::arrow::{
            array::{
                BooleanArray, Date32Array, Decimal128Array, FixedSizeBinaryArray, Float64Array,
                TimestampMicrosecondArray, UInt64Array,
            },
            datatypes::TimeUnit,
        };

        // Every column but id leads one index, and each index covers its column and the key.
        let keys = [
            "tag", "name", "score", "flag", "day", "at", "price", "code", "n",
        ];
        let rows = 12;
        let scores = [
            f64::NAN,
            -0.0,
            0.0,
            1.5,
            -1.5,
            f64::INFINITY,
            f64::NEG_INFINITY,
            2.5,
            0.0,
            1.5,
            -0.0,
            f64::NAN,
        ];
        let fixture = Fixture::new(
            vec![
                column("id", DataType::Int64, false),
                column("tag", DataType::Int64, false),
                column("name", DataType::Utf8, false),
                column("score", DataType::Float64, false),
                column("flag", DataType::Boolean, false),
                column("day", DataType::Date32, false),
                column(
                    "at",
                    DataType::Timestamp(TimeUnit::Microsecond, None),
                    false,
                ),
                column("price", DataType::Decimal128(10, 2), false),
                column("code", DataType::FixedSizeBinary(2), false),
                column("n", DataType::UInt64, false),
            ],
            &["id"],
            keys.iter().map(|key| index(key, &[key], &[])).collect(),
            vec![
                Arc::new(Int64Array::from_iter_values(0..rows)),
                Arc::new(Int64Array::from_iter_values((0..rows).map(|row| row % 4))),
                Arc::new(StringArray::from_iter_values(
                    (0..rows).map(|row| ["", "a", "b", "b\0", "c"][row as usize % 5]),
                )),
                Arc::new(Float64Array::from(scores.to_vec())),
                Arc::new(BooleanArray::from_iter(
                    (0..rows).map(|row| Some(row % 3 == 0)),
                )),
                Arc::new(Date32Array::from_iter_values(
                    (0..rows).map(|row| 19_723 + (row as i32 % 4)),
                )),
                Arc::new(TimestampMicrosecondArray::from_iter_values(
                    (0..rows).map(|row| 1_704_067_200_000_000 + (row % 4) * 1_000_000),
                )),
                Arc::new(
                    Decimal128Array::from_iter_values(
                        (0..rows).map(|row| 1_000 + i128::from(row % 4) * 125),
                    )
                    .with_precision_and_scale(10, 2)
                    .unwrap(),
                ),
                Arc::new(
                    FixedSizeBinaryArray::try_from_iter((0..rows).map(|row| [1, row as u8 % 3]))
                        .unwrap(),
                ),
                Arc::new(UInt64Array::from_iter_values(
                    (0..rows).map(|row| [0, 5, u64::MAX][row as usize % 3]),
                )),
            ],
        )
        .await;

        // An index with a text key column checks no key bytes while it reads, so its range
        // bounds alone select the rows of the name cases.
        for (key, predicate, exact) in [
            ("tag", "tag = 3", true),
            ("tag", "tag >= 2", true),
            ("tag", "tag > 0 AND tag < 3", true),
            ("tag", "tag IN (1, 3)", true),
            ("tag", "tag = 3 AND id >= 5", true),
            ("tag", "tag >= 2 AND id >= 5", false),
            ("name", "name = 'b'", true),
            ("name", "name = ''", true),
            ("name", "name IN ('a', 'c')", true),
            ("name", "name = 'b' AND id >= 5", true),
            ("name", "name = 'b' AND id > 2 AND id < 9", true),
            ("name", "name IN ('a', 'c') AND id >= 5", true),
            ("name", "name = 'b' AND id % 2 = 1", false),
            ("score", "score = 1.5", true),
            ("score", "score = 0.0", true),
            ("score", "score >= 0.0", true),
            ("score", "score <= 1.5", true),
            ("score", "score >= 1.5 AND score <= 2.5", true),
            ("score", "score > 0.0", false),
            ("score", "score < 1.5", false),
            ("flag", "flag", true),
            ("flag", "NOT flag", true),
            ("flag", "flag = false", true),
            ("day", "day = DATE '2024-01-02'", true),
            ("day", "day >= DATE '2024-01-02'", true),
            ("day", "day < DATE '2024-01-03'", true),
            ("at", "at = TIMESTAMP '2024-01-01T00:00:01'", true),
            ("at", "at > TIMESTAMP '2024-01-01T00:00:01'", true),
            ("price", "price = 11.25", true),
            ("price", "price >= 11.25", true),
            ("price", "price < 12.5", true),
            ("code", "code = X'0101'", true),
            ("n", "n = 5", true),
            ("n", "n >= 5", true),
            ("n", "n IN (0, 18446744073709551615)", true),
        ] {
            let sql = format!("SELECT id, {key} FROM orders WHERE {predicate} ORDER BY id");
            fixture.check(&sql).await;
            let (scan, rendered) = fixture.scan(&sql).await;
            assert!(
                scan.plan.index.is_some()
                    && scan.filter.is_none() == exact
                    && rendered.contains(&format!("exact={exact}, row_recheck={}, ", !exact)),
                "{sql} must scan a covering index and check rows only when exact={exact} is \
                 false\n{rendered}"
            );
        }

        // With a two-column primary key, the bounds of a name range reach b only once a is
        // fixed. No key bytes are checked, so the row filter alone enforces b otherwise.
        let pairs = 12;
        let fixture = Fixture::new(
            vec![
                column("a", DataType::Int64, false),
                column("b", DataType::Int64, false),
                column("name", DataType::Utf8, false),
            ],
            &["a", "b"],
            vec![index("name", &["name"], &[])],
            vec![
                Arc::new(Int64Array::from_iter_values((0..pairs).map(|row| row / 4))),
                Arc::new(Int64Array::from_iter_values((0..pairs).map(|row| row % 4))),
                Arc::new(StringArray::from_iter_values(
                    (0..pairs).map(|row| ["x", "y"][row as usize % 2]),
                )),
            ],
        )
        .await;
        for (predicate, exact) in [
            ("name = 'x' AND a >= 1", true),
            ("name = 'x' AND a = 1 AND b >= 2", true),
            ("name = 'x' AND b >= 2", false),
            ("name = 'x' AND a >= 1 AND b >= 2", false),
        ] {
            let sql = format!("SELECT a, b, name FROM orders WHERE {predicate} ORDER BY a, b");
            fixture.check(&sql).await;
            let (scan, rendered) = fixture.scan(&sql).await;
            assert!(
                scan.plan.index.is_some() && scan.filter.is_none() == exact,
                "{sql} must scan the name index and check rows only when exact={exact} is \
                 false\n{rendered}"
            );
        }
    }

    /// A covering index scan judges each primary-key bound by the table column it names, so a
    /// primary key listed after other columns keeps its row filter exactly where it needs one.
    #[tokio::test]
    async fn exact_index_scans_hold_when_the_primary_key_follows_other_columns() {
        // The primary key (a, name) follows tag. Its text column turns off key checks, so the
        // range bounds and the row filter are the only checks on a and name.
        let fixture = Fixture::new(
            vec![
                column("tag", DataType::Int64, false),
                column("a", DataType::Int64, false),
                column("name", DataType::Utf8, false),
                column("v", DataType::Int64, false),
            ],
            &["a", "name"],
            vec![index("tag", &["tag"], &["v"])],
            vec![
                Arc::new(Int64Array::from(vec![7, 7, 7, 7, 9, 9, 7, 8])),
                Arc::new(Int64Array::from(vec![4, 5, 6, 7, 5, 6, 5, 6])),
                Arc::new(StringArray::from(vec![
                    "p", "q", "r", "s", "t", "u", "x", "x",
                ])),
                Arc::new(Int64Array::from(vec![1, 2, 3, 4, 5, 6, 7, 8])),
            ],
        )
        .await;

        // The bounds encode an integer range on a after a fixed tag, but not an IN list on a
        // or a value of name. Tag 7 holds rows outside each of those constraints.
        for (predicate, exact) in [
            ("tag = 7 AND a >= 5", true),
            ("tag IN (7, 9) AND a = 6", true),
            ("tag = 7 AND a IN (5, 6)", false),
            ("tag = 7 AND a >= 5 AND name = 'x'", false),
        ] {
            let sql = format!("SELECT a, name, v FROM orders WHERE {predicate} ORDER BY a, name");
            fixture.check(&sql).await;
            let (scan, rendered) = fixture.scan(&sql).await;
            assert!(
                scan.plan.index.is_some()
                    && scan.filter.is_none() == exact
                    && rendered.contains(&format!("exact={exact}, row_recheck={}, ", !exact)),
                "{sql} must scan the tag index and check rows only when exact={exact} is \
                 false\n{rendered}"
            );
            fixture
                .check(&format!(
                    "SELECT COUNT(*), SUM(v) FROM orders WHERE {predicate}"
                ))
                .await;
        }
    }

    /// A scan reports the most rows its point keys or fetch allow, so a join collects a point
    /// lookup as its build side. The bound is never exact and no other statistic is set.
    #[tokio::test]
    async fn row_bounds_let_joins_collect_point_lookups() {
        let fixture = Fixture::new(
            vec![
                column("a", DataType::Utf8, false),
                column("b", DataType::Int64, false),
                column("c", DataType::Int64, false),
            ],
            &["a", "b"],
            vec![],
            vec![
                Arc::new(StringArray::from(vec!["x", "x", "y", "y", "z", "z"])),
                Arc::new(Int64Array::from(vec![1, 2, 1, 2, 1, 2])),
                Arc::new(Int64Array::from(vec![7, 8, 7, 7, 9, 7])),
            ],
        )
        .await;

        // The point lookup may be written on either side of the join.
        for point_side in ["l", "r"] {
            let sql = format!(
                "SELECT l.a, l.b, r.a, r.b FROM orders l JOIN orders r ON l.c = r.c \
                 WHERE {point_side}.a = 'x' AND {point_side}.b = 1 ORDER BY 1, 2, 3, 4"
            );
            let plan = fixture.plan(&sql).await;
            let rendered = datafusion::physical_plan::displayable(plan.as_ref())
                .indent(true)
                .to_string();
            assert!(
                rendered.contains("mode=CollectLeft")
                    && !rendered.contains("RepartitionExec: partitioning=Hash"),
                "a one-row lookup must be collected without hash repartitioning\n{rendered}"
            );
            fixture.check(&sql).await;
        }

        // DataFusion answers COUNT(*) from an exact row count without reading. The bounds
        // exceed the rows these scans return, so the counts must come from the rows.
        for inner in [
            "SELECT a FROM orders LIMIT 100",
            "SELECT a FROM orders WHERE a IN ('x', 'nope') AND b IN (1, 2) LIMIT 100",
        ] {
            fixture
                .check(&format!("SELECT COUNT(*) FROM ({inner}) AS t"))
                .await;
        }

        // Point keys, a fetch, and a contradiction each bound the rows. A scan with none of
        // them reports nothing.
        let one_point = col("a").eq(lit("x")).and(col("b").eq(lit(1i64)));
        let four_points = in_list(col("a"), vec![lit("x"), lit("nope")], false).and(in_list(
            col("b"),
            vec![lit(1i64), lit(2i64)],
            false,
        ));
        let contradiction = col("a").eq(lit("x")).and(col("a").eq(lit("y")));
        let key_range = col("a").eq(lit("x"));
        for (case, filter, fetch, bound) in [
            ("one point", Some(one_point), None, Some(1)),
            ("four points", Some(four_points.clone()), None, Some(4)),
            (
                "four points under a fetch",
                Some(four_points),
                Some(3),
                Some(3),
            ),
            ("a fetch", None, Some(5), Some(5)),
            ("a contradiction", Some(contradiction), None, Some(0)),
            ("a full scan", None, None, None),
            ("a key range", Some(key_range), None, None),
        ] {
            let scan = KvScanExec::try_new(
                &fixture.table,
                &fixture.context.datafusion().state(),
                None,
                filter.as_slice(),
                fetch,
            )
            .unwrap();
            let mut expected = Statistics::new_unknown(&scan.schema());
            if let Some(bound) = bound {
                expected.num_rows = Precision::Inexact(bound);
            }
            assert_eq!(
                *StatisticsContext::new()
                    .compute(&scan, &StatisticsArgs::new())
                    .unwrap(),
                expected,
                "{case} must report only its inexact row bound"
            );
        }
    }

    /// `store_requests` counts the reads a scan starts. The SDK retries a failed request inside
    /// one read, so the Store sees more requests than the metric reports.
    #[tokio::test]
    async fn store_requests_counts_started_reads_and_not_sdk_retries() {
        let fixture = tagged_orders(3).await;

        // The first range request fails once with a transient error, and the SDK retries it.
        *fixture.rows.failing_ranges.lock().unwrap() = 1;
        let metrics = fixture.scan_metrics("SELECT id FROM orders").await;
        assert_eq!(
            metrics.output_rows(),
            Some(3),
            "the retried read must succeed"
        );
        assert_eq!(
            shape(&fixture.rows.requests.lock().unwrap())
                .iter()
                .map(|(kind, _)| *kind)
                .collect::<Vec<_>>(),
            ["Range", "Range"],
            "the Store must see the failed request and its retry"
        );
        assert_eq!(
            metrics.sum_by_name("store_requests").map(|v| v.as_usize()),
            Some(1),
            "store_requests must count the one read started"
        );
    }

    /// Rows in three groups of the leading key column, with a tag index that covers the amount.
    async fn grouped_orders() -> Fixture {
        Fixture::new(
            vec![
                column("a", DataType::Utf8, false),
                column("b", DataType::Int64, false),
                column("tag", DataType::Int64, false),
                column("amount", DataType::Int64, false),
                column("note", DataType::Utf8, false),
            ],
            &["a", "b"],
            vec![index("tag", &["tag"], &["amount"])],
            vec![
                Arc::new(StringArray::from(vec![
                    "x", "x", "x", "y", "y", "y", "z", "z", "z",
                ])),
                Arc::new(Int64Array::from(vec![1, 2, 3, 1, 2, 3, 1, 2, 3])),
                Arc::new(Int64Array::from(vec![1, 2, 3, 1, 2, 3, 1, 2, 3])),
                Arc::new(Int64Array::from_iter_values((0..9).map(|row| row * 10))),
                Arc::new(StringArray::from_iter_values(
                    (0..9).map(|row| format!("n{row}")),
                )),
            ],
        )
        .await
    }

    /// The query's rows as text in sorted order, so results compare regardless of row order.
    async fn sorted_rows(ctx: &DataFusionSessionContext, sql: &str) -> Vec<String> {
        let mut rows = values(ctx, sql)
            .await
            .unwrap()
            .iter()
            .map(|row| format!("{row:?}"))
            .collect::<Vec<_>>();
        rows.sort();
        rows
    }

    /// Runs `sql` and returns the number of `RangeMany` requests the Store served and the scan's
    /// `store_requests` count.
    async fn range_many_and_store_requests(fixture: &Fixture, sql: &str) -> (usize, usize) {
        fixture.rows.range_many.store(0, Ordering::SeqCst);
        let metrics = fixture.scan_metrics(sql).await;
        (
            fixture.rows.range_many.load(Ordering::SeqCst),
            metrics.sum_by_name("store_requests").unwrap().as_usize(),
        )
    }

    /// A scan of two primary-key or covering-index ranges with no row limit and no promised
    /// order reads both with one request, and EXPLAIN names that request.
    #[tokio::test]
    async fn unordered_scan_without_a_limit_reads_its_ranges_together() {
        let fixture = grouped_orders().await;
        for sql in [
            // Primary-key ranges
            "SELECT a, b, note FROM orders WHERE a IN ('x', 'z')",
            // Covering-index ranges
            "SELECT a, amount FROM orders WHERE tag IN (1, 3)",
            // A row filter the ranges do not enforce
            "SELECT a, b FROM orders WHERE a IN ('x', 'z') AND amount % 20 = 0",
        ] {
            assert_eq!(
                sorted_rows(fixture.context.datafusion(), sql).await,
                sorted_rows(&fixture.native, sql).await,
                "{sql}"
            );
            assert_eq!(
                range_many_and_store_requests(&fixture, sql).await,
                (1, 1),
                "{sql}"
            );
            let (_, rendered) = fixture.scan(sql).await;
            assert!(
                rendered.contains("query_stats=range_many(detail.extra: none)"),
                "{sql} must show query_stats=range_many\n{rendered}"
            );
        }
    }

    /// A scan with a row limit or a promised order reads the ranges after the one it is
    /// emitting in the same request. A scan of one range, a scan for one row, and a scan that
    /// looks up base rows through an index send no request for several ranges.
    #[tokio::test]
    async fn limited_and_ordered_scans_read_ahead() {
        let fixture = grouped_orders().await;
        for (sql, range_many, store_requests) in [
            // Both ranges in one request, three rows of `x` and one of `z`
            (
                "SELECT a, b FROM orders WHERE a IN ('x', 'z') LIMIT 4",
                1,
                1,
            ),
            (
                "SELECT a, b FROM orders WHERE a IN ('x', 'z') ORDER BY a, b",
                1,
                1,
            ),
            (
                "SELECT a, b FROM orders WHERE a IN ('x', 'z') ORDER BY a DESC, b DESC",
                1,
                1,
            ),
            ("SELECT a, b FROM orders WHERE a = 'y'", 0, 1),
            (
                "SELECT a, b FROM orders WHERE a IN ('x', 'z') LIMIT 1",
                0,
                1,
            ),
            ("SELECT note FROM orders WHERE tag IN (1, 3)", 0, 4),
        ] {
            assert_eq!(
                range_many_and_store_requests(&fixture, sql).await,
                (range_many, store_requests),
                "{sql}"
            );
            let (_, rendered) = fixture.scan(sql).await;
            let surface = if range_many > 0 {
                "query_stats=range_many("
            } else {
                "query_stats=streamed_range("
            };
            assert!(
                rendered.contains(surface),
                "{sql} must show {surface}\n{rendered}"
            );
        }

        // The ordered results match the reference table row for row.
        for sql in [
            "SELECT a, b FROM orders WHERE a IN ('x', 'z') ORDER BY a, b",
            "SELECT a, b FROM orders WHERE a IN ('x', 'z') ORDER BY a DESC, b DESC",
            "SELECT a, b FROM orders WHERE a IN ('x', 'z') ORDER BY a, b LIMIT 4",
        ] {
            fixture.check(sql).await;
        }
    }

    /// Seventy groups of the leading key column. Group 10 holds 40 rows, group 20 holds 32, and
    /// every other group one.
    async fn uneven_groups() -> Fixture {
        let groups = (0..70).flat_map(|group| {
            let rows = match group {
                10 => 40,
                20 => 32,
                _ => 1,
            };
            (0..rows).map(move |row| (format!("g{group:02}"), row))
        });
        let (a, b): (Vec<_>, Vec<_>) = groups.unzip();
        Fixture::new(
            vec![
                column("a", DataType::Utf8, false),
                column("b", DataType::Int64, false),
            ],
            &["a", "b"],
            vec![],
            vec![
                Arc::new(StringArray::from(a)),
                Arc::new(Int64Array::from(b)),
            ],
        )
        .await
    }

    /// A range read ahead that returns every entry asked for may have more, and the scan reads
    /// the rest of it in order before it emits the ranges after it.
    #[tokio::test]
    async fn a_range_that_fills_its_read_ahead_is_read_to_its_end_in_order() {
        let fixture = uneven_groups().await;
        let groups = (0..70)
            .map(|group| format!("'g{group:02}'"))
            .collect::<Vec<_>>()
            .join(", ");
        for (order, limit, range_many, store_requests) in [
            // 64 ranges in the first request, at most 32 entries of each one read ahead. Groups 10
            // and 20 both return 32. The rest of group 10 shares the second request with the six
            // ranges still unread, and the empty rest of group 20 takes the third.
            ("a, b", "", 2, 3),
            // In reverse the empty rest of group 20 shares the second request with the six
            // ranges still unread, and the rest of group 10 takes the third.
            ("a DESC, b DESC", "", 2, 3),
            // 20 ranges in one request, at most 20 entries of each one read ahead. Group 10
            // supplies the ten rows still needed from the entries read ahead.
            ("a, b", "LIMIT 20", 1, 1),
        ] {
            let sql =
                format!("SELECT a, b FROM orders WHERE a IN ({groups}) ORDER BY {order} {limit}");
            fixture.check(&sql).await;
            assert_eq!(
                range_many_and_store_requests(&fixture, &sql).await,
                (range_many, store_requests),
                "{sql}"
            );
        }

        // A scan for one row asks for one entry of one range, with a request for that range alone.
        let sql = format!("SELECT a, b FROM orders WHERE a IN ({groups}) ORDER BY a, b LIMIT 1");
        fixture.rows.range_many.store(0, Ordering::SeqCst);
        assert_eq!(shape(&fixture.check(&sql).await), [("Range", 1)]);
        assert_eq!(fixture.rows.range_many.load(Ordering::SeqCst), 0);
    }

    /// The server shares a request's batch size among the cursors it pulls at once. A scan with a
    /// small limit over many ranges still asks each pull for a range's whole read-ahead share.
    #[tokio::test]
    async fn limited_scan_over_many_ranges_pulls_a_share_at_a_time() {
        let fixture = uneven_groups().await;
        let groups = (0..70)
            .map(|group| format!("'g{group:02}'"))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!("SELECT a, b FROM orders WHERE a IN ({groups}) ORDER BY a, b LIMIT 65");
        fixture.check(&sql).await;
        assert!(
            fixture.rows.smallest_pull.load(Ordering::SeqCst)
                >= super::BATCH_FLUSH_ROWS / super::RANGES_PER_REQUEST,
            "every pull must ask for a range's read-ahead share"
        );
    }

    /// A scan holds at most `READ_AHEAD_BYTES` of entries read ahead. One request reads two wide
    /// ranges ahead, and their entries pass the budget. The scan drops the entries past it and
    /// reads them again when their range's turn comes, so no row is lost or repeated.
    #[tokio::test]
    async fn read_ahead_past_its_byte_budget_is_dropped_and_read_again() {
        // The first value of `y` passes the budget alone and fills a frame, so the narrow rows
        // after it arrive later. Either wide value of `z` fits the budget, and both do not.
        let whole = "w".repeat(super::READ_AHEAD_BYTES);
        let half = "w".repeat(super::READ_AHEAD_BYTES / 2 + 1);
        let mut a = vec!["x"];
        let mut s = vec!["n", &whole];
        a.extend(["y"; 1 + 100]);
        s.extend(["n"; 100]);
        a.extend(["z"; 2 + 100]);
        s.extend([half.as_str(); 2]);
        s.extend(["n"; 100]);
        let fixture = cast_orders(a, s).await;
        for (order, store_requests) in [
            // Group `x` is emitted as it arrives. Group `y` keeps no entry and is read from its
            // start. Group `z` keeps its first entry and is read on after it.
            ("a, b", 3),
            // Group `z` is emitted as it arrives. Group `y` keeps its narrow rows and is read
            // on after them, and the row of `x` fits.
            ("a DESC, b DESC", 2),
        ] {
            let sql =
                format!("SELECT a, b FROM orders WHERE a IN ('x', 'y', 'z') ORDER BY {order}");
            fixture.check(&sql).await;
            assert_eq!(
                range_many_and_store_requests(&fixture, &sql).await,
                (1, store_requests),
                "{sql}"
            );
        }
    }

    /// A limited scan filters the entries it read ahead a fetch batch at a time and stops at the
    /// batch that meets its limit. The last entry fails its cast. The first range and the first
    /// batch held for the second meet the limit, so the scan never evaluates it.
    #[tokio::test]
    async fn limited_scan_does_not_filter_entries_read_ahead_past_its_limit() {
        let mut a = vec!["z"; 1 + MIN_FETCH_BATCH_ROWS.get() + 1];
        a[0] = "x";
        let mut s = vec!["1"; a.len()];
        *s.last_mut().unwrap() = "bad";
        let fixture = cast_orders(a, s).await;
        let found = values(fixture.context.datafusion(), CAST_LIMIT_2)
            .await
            .unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(
            range_many_and_store_requests(&fixture, CAST_LIMIT_2).await,
            (1, 1)
        );
    }

    /// A limited scan stops at the run of entries that meets its limit. One frame carries the
    /// first range in two runs, around the row of the second range. The second run holds an entry
    /// that fails its cast. The first run meets the limit, so the scan never evaluates the second.
    #[tokio::test]
    async fn limited_scan_does_not_filter_a_later_run_of_the_frame_that_met_its_limit() {
        // The request asks for a fetch batch for each of its two ranges, so a pull returns one.
        let first = MIN_FETCH_BATCH_ROWS.get() + 1;
        let mut a = vec!["x"; first + 1];
        *a.last_mut().unwrap() = "z";
        let mut s = vec!["1"; a.len()];
        s[first - 1] = "bad";
        let fixture = cast_orders(a, s).await;
        let found = values(fixture.context.datafusion(), CAST_LIMIT_2)
            .await
            .unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(
            range_many_and_store_requests(&fixture, CAST_LIMIT_2).await,
            (1, 1)
        );
    }

    /// A scan of groups `x` and `z` that stops at two rows whose text casts to a positive number.
    const CAST_LIMIT_2: &str =
        "SELECT a, b FROM orders WHERE a IN ('x', 'z') AND CAST(s AS BIGINT) > 0 LIMIT 2";

    /// A table with a row for each group in `a`, numbered in order, and its text in `s`.
    async fn cast_orders(a: Vec<&str>, s: Vec<&str>) -> Fixture {
        let rows = a.len() as i64;
        Fixture::new(
            vec![
                column("a", DataType::Utf8, false),
                column("b", DataType::Int64, false),
                column("s", DataType::Utf8, false),
            ],
            &["a", "b"],
            vec![],
            vec![
                Arc::new(StringArray::from(a)),
                Arc::new(Int64Array::from_iter_values(0..rows)),
                Arc::new(StringArray::from(s)),
            ],
        )
        .await
    }

    /// More ranges than one request holds go in a second request, and no range is lost at the
    /// split. Of the groups asked for, only `x` and `z` hold rows, and one lands in each request.
    #[tokio::test]
    async fn ranges_past_the_request_cap_go_in_further_requests() {
        let fixture = grouped_orders().await;
        let mut groups = (0..=exoware_sdk::limits::MAX_RANGE_MANY_RANGES)
            .map(|group| format!("'g{group:05}'"))
            .collect::<Vec<_>>();
        *groups.first_mut().unwrap() = "'x'".to_string();
        *groups.last_mut().unwrap() = "'z'".to_string();
        let sql = format!(
            "SELECT a, b, note FROM orders WHERE a IN ({})",
            groups.join(", ")
        );
        assert_eq!(
            sorted_rows(fixture.context.datafusion(), &sql).await,
            sorted_rows(&fixture.native, &sql).await,
        );
        assert_eq!(range_many_and_store_requests(&fixture, &sql).await, (2, 2));
    }

    /// EXPLAIN ANALYZE shows the rows a scan emitted and the Store reads it started.
    #[tokio::test]
    async fn explain_analyze_reports_scan_rows_and_store_requests() {
        let fixture = tagged_orders(200).await;
        for (sql, rows) in [
            ("SELECT id FROM orders", 200),
            ("SELECT * FROM orders WHERE tag = 7 LIMIT 3", 3),
            ("SELECT * FROM orders WHERE id IN (500, 501)", 0),
        ] {
            // The metrics must agree with the rows returned and the requests the Store saw.
            let requests = fixture.check(sql).await.len();
            let batches = fixture
                .context
                .sql(&format!("EXPLAIN ANALYZE {sql}"))
                .await
                .unwrap()
                .collect()
                .await
                .unwrap();
            let rendered = pretty_format_batches(&batches).unwrap().to_string();
            let line = rendered
                .lines()
                .find(|line| line.contains("KvScanExec"))
                .unwrap_or_else(|| panic!("the analyzed plan must show the scan\n{rendered}"));
            for metric in [
                format!("output_rows={rows}"),
                format!("store_requests={requests}"),
            ] {
                assert!(
                    line.contains(&metric),
                    "{sql} must report {metric} on the scan\n{line}"
                );
            }
        }

        // The scan task decodes rows and builds batches, so it must record compute time. The
        // recorded value is read directly, because summing time metrics adds at least one
        // nanosecond for each, even an empty one.
        let metrics = fixture.scan_metrics("SELECT id FROM orders").await;
        let compute = metrics.iter().find_map(|metric| match metric.value() {
            MetricValue::ElapsedCompute(time) => Some(time.value()),
            _ => None,
        });
        assert!(
            compute.is_some_and(|nanos| nanos > 0),
            "the scan must record compute time, got {compute:?}"
        );
    }

    /// The tree format shows each fact of a scan on its own line. A value that fits the box
    /// keeps its words whole.
    #[tokio::test]
    async fn tree_explain_shows_one_scan_fact_per_line() {
        let fixture = sortable_orders(false).await;
        for (sql, facts) in [
            (
                "SELECT id FROM orders",
                vec![
                    "mode: primary_key",
                    "predicate: <none>",
                    "exact: true",
                    "row_recheck: false",
                    "ranges: 1",
                    "full_scan_like: true",
                    "query_stats:",
                ],
            ),
            (
                "SELECT s FROM orders ORDER BY s DESC LIMIT 7",
                vec![
                    "fetch: 7",
                    "direction: Reverse",
                    "mode:",
                    "secondary_index(ix_s,",
                    "lexicographic)",
                    "predicate: <none>",
                    "full_scan_like: false",
                    "constrained_prefix: 0",
                ],
            ),
            (
                "SELECT u, id FROM orders WHERE u IN (3, 5, 9)",
                vec![
                    "predicate:",
                    "u IN (3, 5, 9)",
                    "ranges: 3",
                    "constrained_prefix: 1",
                ],
            ),
        ] {
            let lines = fixture.tree_box(sql).await;
            for fact in facts {
                assert!(
                    lines.iter().any(|line| line == fact),
                    "{sql} must show {fact:?} on its own line, got {lines:#?}"
                );
            }

            // Every word in the box is a whole word of the one-line display, so no fact is
            // missing from that display and no line breaks inside a word.
            let (scan, _) = fixture.scan(sql).await;
            let one_line = datafusion::physical_plan::displayable(&scan)
                .one_line()
                .to_string();
            let words = |text: &str| {
                text.split(|c: char| !c.is_alphanumeric() && c != '_')
                    .filter(|word| !word.is_empty())
                    .map(str::to_string)
                    .collect::<std::collections::HashSet<_>>()
            };
            let known = words(&one_line);
            for word in words(&lines.join(" ")) {
                assert!(
                    known.contains(&word),
                    "{sql} must not show the fragment {word:?}, got {lines:#?}"
                );
            }
        }
    }

    /// A line break inside a value stays inside that value, so a literal can neither add nor
    /// replace a field of the tree display.
    #[tokio::test]
    async fn tree_explain_keeps_a_multi_line_value_in_its_field() {
        // The two literals differ only where the first has a line break before `mode=`.
        let fixture = sortable_orders(false).await;
        let spoofed = fixture
            .tree_box("SELECT s FROM orders WHERE s = 'a\nmode=spoof'")
            .await;
        let plain = fixture
            .tree_box("SELECT s FROM orders WHERE s = 'a_nmode=spoof'")
            .await;

        // Only the predicate line may differ. It must show the break as an escape.
        assert!(
            spoofed.iter().any(|line| line == "secondary_index(ix_s,"),
            "the literal must not replace the mode, got {spoofed:#?}"
        );
        let differing = spoofed
            .iter()
            .zip(&plain)
            .filter(|(spoofed, plain)| spoofed != plain)
            .collect::<Vec<_>>();
        assert_eq!(
            (spoofed.len(), differing),
            (
                plain.len(),
                vec![(
                    &r"s = 'a\nmode=spoof'".to_string(),
                    &"s = 'a_nmode=spoof'".to_string()
                )]
            ),
            "the literal must stay one escaped predicate value, got {spoofed:#?}"
        );

        // Other control characters and the escape character itself stay distinguishable.
        assert_eq!(
            crate::diagnostics::escape_tree_value("a\\n\tb\u{7}\r\n"),
            r"a\\n\tb\u{7}\r\n"
        );
    }

    /// Sort and limit pushdown share the cached plan.
    #[test]
    fn sort_and_fetch_clones_share_cached_plan() {
        // The tag index covers amount so the scan can use its key order.
        let schema = KvSchema::new(StoreClient::new("http://127.0.0.1:1").unprefixed())
            .table(
                "orders",
                vec![
                    column("id", DataType::Int64, false),
                    column("tag", DataType::Int64, false),
                    column("amount", DataType::Int64, false),
                ],
                vec!["id".into()],
                vec![index("tag", &["tag"], &["amount"])],
            )
            .unwrap();

        // Fixing tag leaves the id suffix ordered. The projection puts id at output position 2.
        let state = DataFusionSessionContext::new().state();
        let scan = KvScanExec::try_new(
            &schema.tables()[0].1,
            &state,
            Some(&vec![2, 1, 0]),
            &[col("tag").eq(lit(7i64))],
            None,
        )
        .unwrap();

        // A descending id sort must push down exactly and clone the scan. Applying a limit
        // creates another clone.
        let SortOrderPushdownResult::Exact { inner: sorted } = scan
            .try_pushdown_sort(&[PhysicalSortExpr {
                expr: Arc::new(Column::new("id", 2)),
                options: SortOptions {
                    descending: true,
                    ..Default::default()
                },
            }])
            .unwrap()
        else {
            panic!("a fixed tag must leave the primary-key suffix ordered");
        };
        let limited = sorted.with_fetch(Some(2)).unwrap();

        // Both clones must share the original plan.
        for clone in [sorted, limited] {
            let clone = clone.downcast_ref::<KvScanExec>().unwrap();
            assert!(Arc::ptr_eq(&scan.plan, &clone.plan));
        }
    }

    /// Runs a query whose first index entries have no base row, and returns the number of base
    /// rows its lookups fetched. One entry of each of `missing_tags` has no row. `live` rows with
    /// tag 7 follow, and every row has a body of `body_size` bytes.
    async fn rows_fetched_after_missing(
        missing_tags: &[i64],
        live: usize,
        body_size: usize,
        cover: &[&str],
        sql: &str,
    ) -> usize {
        let missing = missing_tags.len();
        let count = missing + live;
        let tags = missing_tags.iter().copied().chain(vec![7; live]);
        let body = "p".repeat(body_size);
        let fixture = Fixture::new(
            vec![
                column("id", DataType::Int64, false),
                column("tag", DataType::Int64, false),
                column("amount", DataType::Int64, false),
                column("body", DataType::Utf8, false),
            ],
            &["id"],
            vec![index("tag", &["tag"], cover)],
            vec![
                Arc::new(Int64Array::from_iter_values(0..count as i64)),
                Arc::new(Int64Array::from_iter_values(tags)),
                Arc::new(Int64Array::from_iter_values(0..count as i64)),
                Arc::new(StringArray::from(vec![body.as_str(); count])),
            ],
        )
        .await;

        // Base rows sort before index entries, so the lowest keys are the rows to remove.
        for _ in 0..missing {
            let (key, _) = fixture.rows.values.lock().unwrap().pop_first().unwrap();
            let key = fixture.prefix.decode_key(&key).unwrap();
            assert!(fixture.table.model.primary_key_prefix.matches(&key));
        }

        let answer = values(fixture.context.datafusion(), sql).await.unwrap();
        assert_eq!(answer, [[ScalarValue::Int64(Some(missing as i64))]]);
        let requests = fixture.rows.requests.lock().unwrap();
        let stored = fixture.rows.values.lock().unwrap();
        requests
            .iter()
            .filter_map(|request| match request {
                Request::GetMany(keys) => Some(keys),
                _ => None,
            })
            .flatten()
            .filter(|key| stored.contains_key(*key))
            .count()
    }

    /// Ranges that end after one entry without a row do not enlarge the lookups of later ranges.
    #[tokio::test]
    async fn short_ranges_without_rows_do_not_enlarge_later_lookups() {
        let sql = "SELECT amount FROM orders WHERE tag IN (1, 2, 3, 4, 5, 6, 7) LIMIT 1";
        let rows = rows_fetched_after_missing(&[1, 2, 3, 4, 5, 6], 2048, 16, &[], sql).await;
        assert_eq!(rows, super::MIN_FETCH_BATCH_ROWS.get());
    }

    /// The server splits wide index entries into frames by size. Each frame gets its own lookup,
    /// so a small limit fetches the base rows of one frame and not of a full batch.
    #[tokio::test]
    async fn a_lookup_covers_no_more_than_one_index_frame() {
        let sql = "SELECT amount FROM orders WHERE tag = 7 LIMIT 1";
        let rows = rows_fetched_after_missing(&[7], 64, 1024 * 1024, &["body"], sql).await;
        assert!((1..=16).contains(&rows), "{rows}");
    }
}
