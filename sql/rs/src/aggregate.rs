use crate::{diagnostics::*, filter::*, predicate::*, session::read_session, types::*};
use async_trait::async_trait;
use datafusion::{
    arrow::{
        array::{ArrayRef, UInt64Array},
        compute::cast_with_options,
        datatypes::{i256, DataType, Schema, SchemaRef, TimeUnit},
        record_batch::RecordBatch,
    },
    catalog::Session,
    common::{
        format::DEFAULT_CAST_OPTIONS,
        tree_node::{Transformed, TreeNode, TreeNodeRecursion, TreeNodeRewriter},
        DFSchemaRef, DataFusionError, Result as DataFusionResult, ScalarValue,
    },
    datasource::source_as_provider,
    execution::context::{QueryPlanner, TaskContext},
    functions_aggregate::{
        average::Avg,
        count::Count,
        min_max::{Max, Min},
        sum::Sum,
    },
    logical_expr::{
        physical_planning_context::PhysicalPlanningContext,
        utils::{conjunction, disjunction},
        Aggregate, Expr, ExprSchemable, Extension, LogicalPlan, Operator, UserDefinedLogicalNode,
        UserDefinedLogicalNodeCore,
    },
    optimizer::optimizer::OptimizerRule,
    physical_expr::{
        aggregate::LoweredAggregateBuilder, expressions::Column, EquivalenceProperties,
        Partitioning, PhysicalExpr,
    },
    physical_plan::{
        aggregates::{AggregateExec, AggregateMode, PhysicalGroupBy},
        execution_plan::{Boundedness, EmissionType},
        metrics::{BaselineMetrics, ExecutionPlanMetricsSet, MetricBuilder, MetricsSet, Time},
        stream::RecordBatchStreamAdapter,
        DisplayAs, DisplayFormatType, ExecutionPlan, PlanProperties, SendableRecordBatchStream,
    },
    physical_planner::{DefaultPhysicalPlanner, ExtensionPlanner, PhysicalPlanner},
};
use exoware_proto::{
    query, to_domain_reduced_value_from_view, RangeReduceOp, RangeReduceParams, RangeReducerSpec,
};
use exoware_sdk as exoware_proto;
use exoware_sdk::{
    kv_codec::{
        KvExpr, KvFieldKind, KvFieldRef, KvPredicate, KvPredicateCheck, KvPredicateConstraint,
        KvReducedValue,
    },
    limits::MAX_REDUCE_MANY_RANGES,
    PrefixedStoreClient, ReadSession, ReduceRangeSpec,
};
use futures::{stream::BoxStream, StreamExt, TryStreamExt};
use std::{
    cmp::Ordering,
    fmt,
    hash::{Hash, Hasher},
    sync::Arc,
};

/// Optimizer rule that replaces a DataFusion `Aggregate` over a `KvTable` scan with a
/// `KvAggregateNode` when every group and aggregate expression compiles to Store reductions.
///
/// The scan may sit beneath projections and subquery aliases, and plans the rule cannot
/// compile are left unchanged.
#[derive(Debug)]
pub(crate) struct KvAggregatePushdownRule;

/// Key space read by a Store reduction and used to locate each input column.
#[derive(Debug, Clone)]
pub(crate) enum AggregateAccessPath {
    /// Base rows keyed by primary key. Columns come from the primary key bytes or the row value.
    PrimaryKey,
    /// Index entries supply columns from the index key, the trailing primary key, or
    /// values the index stores.
    SecondaryIndex {
        /// Position in the table's resolved index specifications.
        spec_idx: usize,
    },
}

/// How one aggregate expression's DataFusion state columns are read from a job's reducer
/// results. Indices point into the owning job's `request.reducers`.
#[derive(Debug, Clone)]
pub(crate) enum AggregateOutputPlan {
    /// One reducer result fills the expression's single state column.
    Direct {
        /// Reducer supplying the aggregate's only state value.
        reducer_idx: usize,
    },
    /// Two reducer results fill the count and sum state columns of `AVG`.
    Avg {
        /// Sum reducer, mapped to the second state column.
        sum_idx: usize,
        /// Count reducer, mapped to the first state column.
        count_idx: usize,
    },
}

/// DataFusion aggregate function that can be pushed down to Store reductions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AggregatePushdownFunction {
    /// `COUNT`, reduced as a row count or a count of non-null argument values.
    Count,
    /// Sum of non-null argument values.
    Sum,
    /// Minimum non-null argument value.
    Min,
    /// Maximum non-null argument value.
    Max,
    /// `AVG`, reduced as a sum and a count of the argument. Pushdown requires a `Float64`
    /// result type.
    Avg,
}

/// Scalar expression over table columns that Store reducers can evaluate per row.
///
/// The tree is independent of the access path. It becomes a `KvExpr` only once a job has
/// chosen where each referenced column is decoded from.
///
/// Two expressions are equal when they are the same tree with the same literals. A `Float64`
/// literal equals only a literal with the same bits. Zeros of opposite sign are different
/// divisors, and a NaN is the same value wherever it is written.
#[derive(Debug, Clone)]
pub(crate) enum PushdownValueExpr {
    /// Column at this index in the table model's columns.
    Column(usize),
    /// Same value for every input row.
    Literal(KvReducedValue),
    /// Sum of the operands.
    Add(Box<Self>, Box<Self>),
    /// Left operand minus right operand.
    Sub(Box<Self>, Box<Self>),
    /// Product of the operands.
    Mul(Box<Self>, Box<Self>),
    /// Left operand divided by right operand.
    Div(Box<Self>, Box<Self>),
    /// Conversion of an `Int64` or `UInt64` operand to `Float64`.
    CastFloat64(Box<Self>),
    /// Lowercase form of a `Utf8` operand.
    Lower(Box<Self>),
    /// `date_trunc('day', ...)` of a date or timezone-free timestamp operand.
    DateTruncDay(Box<Self>),
}

impl PartialEq for PushdownValueExpr {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Column(left), Self::Column(right)) => left == right,
            (
                Self::Literal(KvReducedValue::Float64(left)),
                Self::Literal(KvReducedValue::Float64(right)),
            ) => left.to_bits() == right.to_bits(),
            (Self::Literal(left), Self::Literal(right)) => left == right,
            (Self::Add(left, right), Self::Add(other_left, other_right))
            | (Self::Sub(left, right), Self::Sub(other_left, other_right))
            | (Self::Mul(left, right), Self::Mul(other_left, other_right))
            | (Self::Div(left, right), Self::Div(other_left, other_right)) => {
                left == other_left && right == other_right
            }
            (Self::CastFloat64(inner), Self::CastFloat64(other_inner))
            | (Self::Lower(inner), Self::Lower(other_inner))
            | (Self::DateTruncDay(inner), Self::DateTruncDay(other_inner)) => inner == other_inner,
            _ => false,
        }
    }
}

impl PushdownValueExpr {
    pub(crate) fn collect_columns(&self, out: &mut Vec<usize>) {
        match self {
            Self::Column(col_idx) => out.push(*col_idx),
            Self::Literal(_) => {}
            Self::Add(left, right)
            | Self::Sub(left, right)
            | Self::Mul(left, right)
            | Self::Div(left, right) => {
                left.collect_columns(out);
                right.collect_columns(out);
            }
            Self::CastFloat64(inner) | Self::Lower(inner) | Self::DateTruncDay(inner) => {
                inner.collect_columns(out)
            }
        }
    }
}

/// Value an aggregate function consumes from each row.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum AggregatePushdownArgument {
    /// Every row counts, as in `COUNT(*)` or `COUNT` of a non-null literal. Only `COUNT` uses it.
    CountAll,
    /// Expression evaluated for each row.
    Expr(PushdownValueExpr),
}

/// Aggregate call rewritten into a pushdown function, a per-row argument, and the row
/// conditions that limit which rows it reduces.
#[derive(Debug, Clone)]
pub(crate) struct NormalizedAggregateExpr {
    /// Aggregate function to reduce with.
    pub(crate) func: AggregatePushdownFunction,
    /// Value reduced from each selected row.
    pub(crate) argument: AggregatePushdownArgument,
    /// Aggregate-local `FILTER (WHERE ...)`, evaluated by the reducer. Scalar plans fold it into
    /// `guard`. A guard moves here when its aggregate joins the seed job or the job of an unguarded
    /// aggregate.
    pub(crate) filter: Option<Expr>,
    /// Condition applied to the job's input, so it can narrow key ranges. Combines the
    /// disjunction of `CASE WHEN` conditions with `filter` for scalar aggregates.
    pub(crate) guard: Option<Expr>,
}

/// One Store range reduction, issued once per key range on a single access path.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct AggregateReduceJob {
    /// Reducers, group keys, and row filter, all compiled against the job's access path.
    /// Each range returns partial results per group, or one scalar result when `group_by` is
    /// empty.
    pub(crate) request: RangeReduceParams,
    /// Primary key or secondary index key ranges to reduce, each one reduction in the
    /// aggregate's ReduceMany request.
    /// The ranges may cover more rows than the filters accept, and `request.filter` enforces
    /// the rest. Ranges that hold exactly the accepted rows need no filter.
    /// Empty when the predicate yields no range, so the job reduces nothing.
    pub(crate) ranges: Vec<KeyRange>,
}

impl AggregateReduceJob {
    /// Whether one job, which sends one params entry for all its ranges, can carry the
    /// reducers of both. The jobs must read
    /// the same ranges and send the Store the same group keys and row filter, compared in
    /// their wire form so that float literals and bounds match bit for bit.
    fn shares_request(&self, other: &Self) -> bool {
        let group_keys_and_filter = |job: &Self| {
            buffa::Message::encode_to_bytes(&exoware_proto::to_proto_reduce_params(
                RangeReduceParams {
                    reducers: Vec::new(),
                    group_by: job.request.group_by.clone(),
                    filter: job.request.filter.clone(),
                },
            ))
        };
        self.ranges == other.ranges && group_keys_and_filter(self) == group_keys_and_filter(other)
    }
}

/// Store job and output mapping compiled for one aggregate expression before jobs are merged.
#[derive(Debug, Clone)]
pub(crate) struct AggregateExprPlan {
    /// Job that reduces only this expression.
    pub(crate) job: AggregateReduceJob,
    /// State mapping whose indices point into `job.request.reducers`.
    pub(crate) output: AggregateOutputPlan,
}

/// Store job shared by aggregate expressions with identical ranges, group keys, and row filter.
#[derive(Debug, Clone)]
pub(crate) struct CombinedAggregateJob {
    /// Job whose reducers are the concatenation of every member expression's reducers.
    pub(crate) job: AggregateReduceJob,
    /// Members as pairs of the expression's position in the aggregate's `aggr_expr` and its
    /// output mapping, rebased onto the combined reducer list. Empty for the seed job.
    pub(crate) expr_plans: Vec<(usize, AggregateOutputPlan)>,
}

/// Compiled Store reductions that produce partial aggregate states for one SQL aggregate.
///
/// Expressions whose jobs read the same ranges with the same group keys and row filter share one
/// job. Each job sends its params once, and each of its ranges is one reduction in a single
/// ReduceMany request for the whole aggregate:
///
/// ```text
///   expressions   jobs                ranges (one ReduceMany request)
///
///   expr 0 --+                   +--> range A --+
///            +--> job 0 ---------+              |
///   expr 1 --+                   +--> range B --+--> partial state rows
///                                               |
///   expr 2 -----> job 1 ------------> range C --+
/// ```
///
/// Each job has its own access path and ranges. The same group can therefore appear in several
/// rows, and DataFusion merges those rows in its final aggregate. `seed_job`, when present, goes
/// first in the same request. Every job reads one Store sequence unless the aggregate exceeds a
/// request's caps.
#[derive(Debug, Clone)]
pub(crate) struct AggregatePushdownSpec {
    /// Store client for the table's key prefix.
    pub(crate) store: PrefixedStoreClient,
    /// Number of `GROUP BY` expressions. They are the leading fields of `schema` and of the
    /// state schema. Zero for a scalar aggregate.
    pub(crate) group_count: usize,
    /// Reducer-free job that enumerates groups under the scan filters when every aggregate keeps
    /// its guard as its own job's row filter, including grouping without aggregates. Preserves
    /// groups that none of the aggregate jobs emit.
    pub(crate) seed_job: Option<AggregateReduceJob>,
    /// Jobs that compute the aggregate expressions. Each expression belongs to exactly one job.
    pub(crate) aggregate_jobs: Vec<CombinedAggregateJob>,
    /// `EXPLAIN` details for the seed job and each entry of `aggregate_jobs`.
    pub(crate) diagnostics: AggregatePushdownDiagnostics,
    /// Final output schema of the original aggregate: group fields followed by one field per
    /// aggregate expression.
    pub(crate) schema: SchemaRef,
}

/// Leaf execution plan that runs Store reduce jobs and emits partial aggregate states.
///
/// It feeds an `AggregateExec` in `AggregateMode::Final` mode. That operator merges rows
/// with equal group keys and evaluates each DataFusion aggregate from the merged states.
#[derive(Debug, Clone)]
pub(crate) struct KvAggregateExec {
    /// Jobs to run and the shapes needed to decode their responses.
    pub(crate) spec: Arc<AggregatePushdownSpec>,
    /// Single-partition, bounded properties whose schema is the group fields followed by every
    /// aggregate's state fields in expression order.
    pub(crate) properties: Arc<PlanProperties>,
    /// For each aggregate expression, the schema index of its first state field.
    state_offsets: Vec<usize>,
    /// State values for fields a job does not compute, excluding group fields.
    /// Nullable fields start null, and non-nullable fields start at zero.
    empty_states: Vec<ScalarValue>,
    /// Runtime metrics shown by `EXPLAIN ANALYZE`. `output_rows` counts partial-state rows,
    /// `elapsed_compute` is the time spent decoding responses, `store_requests` counts the
    /// ReduceMany requests the node starts, and `store_ranges` counts the ranges they reduce.
    /// A retry that the SDK makes inside one request is not counted.
    metrics: ExecutionPlanMetricsSet,
}

impl KvAggregatePushdownRule {
    pub(crate) const fn new() -> Self {
        Self
    }

    pub(crate) fn try_rewrite_plan(
        &self,
        plan: LogicalPlan,
    ) -> DataFusionResult<Transformed<LogicalPlan>> {
        let LogicalPlan::Aggregate(aggregate) = plan else {
            return Ok(Transformed::no(plan));
        };

        let expressions = aggregate
            .group_expr
            .iter()
            .chain(&aggregate.aggr_expr)
            .cloned()
            .collect();
        let Ok(Some((scan, expressions))) = aggregate_scan_input(
            &aggregate.input,
            expressions,
            !aggregate.group_expr.is_empty(),
        ) else {
            return Ok(Transformed::no(LogicalPlan::Aggregate(aggregate)));
        };
        let (group_exprs, aggr_exprs) = expressions.split_at(aggregate.group_expr.len());
        let Ok(provider) = source_as_provider(&scan.source) else {
            return Ok(Transformed::no(LogicalPlan::Aggregate(aggregate)));
        };
        let Some(kv_table) = provider.downcast_ref::<KvTable>() else {
            return Ok(Transformed::no(LogicalPlan::Aggregate(aggregate)));
        };
        let Some(spec) = try_build_aggregate_pushdown_spec(
            kv_table,
            scan,
            group_exprs,
            aggr_exprs,
            &aggregate.schema,
        )?
        else {
            return Ok(Transformed::no(LogicalPlan::Aggregate(aggregate)));
        };

        let plan = LogicalPlan::Extension(Extension {
            node: Arc::new(KvAggregateNode {
                aggregate,
                spec: Arc::new(spec),
            }),
        });
        Ok(Transformed::yes(plan))
    }
}

/// Applies [`KvAggregatePushdownRule::try_rewrite_plan`] to every node of a plan, inputs
/// first, except to a group-only aggregate that a limit reaches.
///
/// DataFusion's traversal drives the rewriter, so the rule adds no recursion of its own and
/// a deep plan grows the stack the way it does in DataFusion's own rules.
struct AggregatePushdownRewriter<'a> {
    /// Rule whose rewrite each node receives.
    rule: &'a KvAggregatePushdownRule,
    /// Whether a limit reaches the inputs of each node between the root and the node being
    /// visited, innermost last.
    input_limited: Vec<bool>,
}

impl AggregatePushdownRewriter<'_> {
    /// Whether a limit reaches the node being visited. The root has no limit above it.
    fn limited(&self) -> bool {
        self.input_limited.last().copied().unwrap_or(false)
    }
}

impl TreeNodeRewriter for AggregatePushdownRewriter<'_> {
    type Node = LogicalPlan;

    fn f_down(&mut self, plan: LogicalPlan) -> DataFusionResult<Transformed<LogicalPlan>> {
        // DataFusion only stops distinct aggregation early when the limit sits directly above
        // it. Its limit pushdown moves a limit below a projection or a subquery alias, so a
        // limit above either of them reaches their input. A plan embedded in an expression,
        // such as a scalar subquery, is a query of its own with no limit above it. The
        // traversal enters it through a `Subquery` node, which no limit passes.
        let input_limited = match &plan {
            LogicalPlan::Limit(_) => plan.fetch()?.is_some(),
            LogicalPlan::Projection(_) | LogicalPlan::SubqueryAlias(_) => self.limited(),
            _ => false,
        };
        self.input_limited.push(input_limited);
        Ok(Transformed::no(plan))
    }

    fn f_up(&mut self, plan: LogicalPlan) -> DataFusionResult<Transformed<LogicalPlan>> {
        self.input_limited.pop();
        if self.limited()
            && matches!(&plan, LogicalPlan::Aggregate(aggregate) if aggregate.aggr_expr.is_empty())
        {
            return Ok(Transformed::no(plan));
        }
        self.rule.try_rewrite_plan(plan)
    }
}

fn aggregate_scan_input(
    mut input: &LogicalPlan,
    mut expressions: Vec<Expr>,
    grouped: bool,
) -> DataFusionResult<Option<(&datafusion::logical_expr::TableScan, Vec<Expr>)>> {
    loop {
        let (schema, replacements, next) = match input {
            LogicalPlan::TableScan(scan) if scan.fetch.is_none() => {
                return Ok(Some((scan, expressions)))
            }
            LogicalPlan::Projection(projection) => (
                &projection.schema,
                projection
                    .expr
                    .iter()
                    .map(|expr| strip_alias_expr(expr).clone())
                    .collect::<Vec<_>>(),
                projection.input.as_ref(),
            ),
            LogicalPlan::SubqueryAlias(alias) => (
                &alias.schema,
                alias
                    .input
                    .schema()
                    .columns()
                    .into_iter()
                    .map(Expr::Column)
                    .collect(),
                alias.input.as_ref(),
            ),
            _ => return Ok(None),
        };

        // Input projections execute before scalar FILTER and CASE. Inlining an expression
        // behind those guards would suppress an error it raises on a row the guard
        // excludes, so only expressions that cannot raise are followed.
        for expr in &expressions {
            let Expr::AggregateFunction(aggregate) = strip_alias_expr(expr) else {
                continue;
            };
            for argument in &aggregate.params.args {
                let guarded = (!grouped && aggregate.params.filter.is_some())
                    || argument.exists(|expr| Ok(matches!(expr, Expr::Case(_))))?;
                if guarded
                    && argument.exists(|expr| {
                        let Expr::Column(column) = expr else {
                            return Ok(false);
                        };
                        Ok(!cannot_raise(
                            &replacements[schema.index_of_column(column)?],
                        )?)
                    })?
                {
                    return Ok(None);
                }
            }
        }
        expressions = expressions
            .into_iter()
            .map(|expr| {
                Ok(expr
                    .transform_up(|expr| match expr {
                        Expr::Column(column) => Ok(Transformed::yes(
                            replacements[schema.index_of_column(&column)?].clone(),
                        )),
                        expr => Ok(Transformed::no(expr)),
                    })?
                    .data)
            })
            .collect::<DataFusionResult<_>>()?;
        input = next;
    }
}

/// Whether evaluating `expr` cannot fail on any row, so it gives the same values and no
/// error whether it runs before a guard or behind it.
///
/// Every node must be a column, a literal, a comparison, `IS [NOT] NULL`, `IN`, `AND`, `OR`, or
/// `NOT`. After type coercion their operands have matching types, and Arrow's kernels for them fail
/// only on mismatched types or lengths. Casts, arithmetic, function calls, and `CASE` are excluded.
/// So are `IS TRUE` and `IS FALSE` tests, because DataFusion fails to plan them in a projection
/// beneath an aggregate when their operand is nullable.
fn cannot_raise(expr: &Expr) -> DataFusionResult<bool> {
    let listed = |node: &Expr| match node {
        Expr::Column(_)
        | Expr::Literal(..)
        | Expr::Not(_)
        | Expr::IsNull(_)
        | Expr::IsNotNull(_)
        | Expr::InList(_) => true,
        Expr::BinaryExpr(binary) => matches!(
            binary.op,
            Operator::Eq
                | Operator::NotEq
                | Operator::Lt
                | Operator::LtEq
                | Operator::Gt
                | Operator::GtEq
                | Operator::And
                | Operator::Or
        ),
        _ => false,
    };
    Ok(!expr.exists(|node| Ok(!listed(node)))?)
}

impl OptimizerRule for KvAggregatePushdownRule {
    fn name(&self) -> &str {
        "kv_aggregate_pushdown"
    }

    fn rewrite(
        &self,
        plan: LogicalPlan,
        _config: &dyn datafusion::optimizer::optimizer::OptimizerConfig,
    ) -> DataFusionResult<Transformed<LogicalPlan>> {
        plan.rewrite_with_subqueries(&mut AggregatePushdownRewriter {
            rule: self,
            input_limited: Vec::new(),
        })
    }
}

/// Logical plan node that stands in for an aggregate whose input scan the Store reduces.
///
/// The node has no inputs because the Store jobs read the table directly.
#[derive(Debug, Clone)]
struct KvAggregateNode {
    /// Original aggregate. It owns the node's output schema and logical identity, and its
    /// aggregate expressions plan the final DataFusion aggregation.
    aggregate: Aggregate,
    /// Store jobs compiled from `aggregate`.
    spec: Arc<AggregatePushdownSpec>,
}

impl PartialEq for KvAggregateNode {
    fn eq(&self, other: &Self) -> bool {
        self.aggregate == other.aggregate
    }
}

impl Eq for KvAggregateNode {}

impl PartialOrd for KvAggregateNode {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        self.aggregate.partial_cmp(&other.aggregate)
    }
}

impl Hash for KvAggregateNode {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.aggregate.hash(state);
    }
}

impl UserDefinedLogicalNodeCore for KvAggregateNode {
    fn name(&self) -> &str {
        "KvAggregate"
    }

    fn inputs(&self) -> Vec<&LogicalPlan> {
        vec![]
    }

    fn schema(&self) -> &DFSchemaRef {
        &self.aggregate.schema
    }

    fn expressions(&self) -> Vec<Expr> {
        vec![]
    }

    fn fmt_for_explain(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KvAggregate: grouped={}", self.spec.diagnostics.grouped)
    }

    fn with_exprs_and_inputs(
        &self,
        exprs: Vec<Expr>,
        inputs: Vec<LogicalPlan>,
    ) -> DataFusionResult<Self> {
        if !exprs.is_empty() || !inputs.is_empty() {
            return Err(DataFusionError::Internal(
                "KvAggregate has no expressions or inputs".to_string(),
            ));
        }
        Ok(self.clone())
    }
}

/// Plans Store aggregates when composing a custom DataFusion physical planner.
#[derive(Debug, Default)]
pub struct KvAggregateExtensionPlanner;

#[async_trait]
impl ExtensionPlanner for KvAggregateExtensionPlanner {
    async fn plan_extension(
        &self,
        _planner: &dyn PhysicalPlanner,
        node: &dyn UserDefinedLogicalNode,
        _logical_inputs: &[&LogicalPlan],
        _physical_inputs: &[Arc<dyn ExecutionPlan>],
        session: &dyn Session,
        planning_ctx: &PhysicalPlanningContext,
    ) -> DataFusionResult<Option<Arc<dyn ExecutionPlan>>> {
        let Some(node) = node.as_any().downcast_ref::<KvAggregateNode>() else {
            return Ok(None);
        };
        let input_schema = node.aggregate.input.schema();
        let group_count = node.spec.group_count;
        let aggregates = node
            .aggregate
            .aggr_expr
            .iter()
            .enumerate()
            .map(|(idx, expr)| {
                Ok(LoweredAggregateBuilder::new(
                    expr,
                    input_schema,
                    input_schema.as_arrow(),
                    session.execution_props(),
                    planning_ctx,
                )
                .with_name(node.spec.schema.field(group_count + idx).name())
                .build()?
                .aggregate)
            })
            .collect::<DataFusionResult<Vec<_>>>()?;
        let mut fields = node.spec.schema.fields()[..group_count].to_vec();
        let mut state_offsets = Vec::with_capacity(aggregates.len());
        let mut empty_states = Vec::new();
        for aggregate in &aggregates {
            state_offsets.push(fields.len());
            for field in aggregate.state_fields()? {
                empty_states.push(if field.is_nullable() {
                    ScalarValue::try_new_null(field.data_type())?
                } else {
                    ScalarValue::new_zero(field.data_type())?
                });
                fields.push(field);
            }
        }
        let state_schema = Arc::new(Schema::new(fields));
        let group_by = PhysicalGroupBy::new_single(
            node.spec.schema.fields()[..group_count]
                .iter()
                .enumerate()
                .map(|(idx, field)| {
                    (
                        Arc::new(Column::new(field.name(), idx)) as Arc<dyn PhysicalExpr>,
                        field.name().clone(),
                    )
                })
                .collect(),
        );
        let source = Arc::new(KvAggregateExec {
            spec: node.spec.clone(),
            properties: Arc::new(PlanProperties::new(
                EquivalenceProperties::new(state_schema),
                Partitioning::UnknownPartitioning(1),
                EmissionType::Incremental,
                Boundedness::Bounded,
            )),
            state_offsets,
            empty_states,
            metrics: ExecutionPlanMetricsSet::new(),
        });
        Ok(Some(Arc::new(AggregateExec::try_new(
            AggregateMode::Final,
            group_by,
            aggregates,
            vec![None; node.aggregate.aggr_expr.len()],
            source,
            Arc::new(input_schema.as_arrow().clone()),
        )?)))
    }
}

/// Query planner that adds `KvAggregateExtensionPlanner` to DataFusion's default planner.
#[derive(Debug)]
pub(crate) struct KvQueryPlanner;

#[async_trait]
impl QueryPlanner for KvQueryPlanner {
    async fn create_physical_plan(
        &self,
        plan: &LogicalPlan,
        session: &dyn Session,
    ) -> DataFusionResult<Arc<dyn ExecutionPlan>> {
        DefaultPhysicalPlanner::with_extension_planners(vec![Arc::new(KvAggregateExtensionPlanner)])
            .create_physical_plan(plan, session)
            .await
    }
}

impl DisplayAs for KvAggregateExec {
    fn fmt_as(&self, t: DisplayFormatType, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The tree renderer shows each line as one `key=value` fact and keeps one value per key.
        // Each access-path fact therefore lists its value for every job, in the order of the `jobs`
        // line, with `none` for a job that lacks the fact. Each value is escaped to stay on its
        // line.
        if t == DisplayFormatType::TreeRender {
            let diagnostics = &self.spec.diagnostics;
            let labels = diagnostics
                .seed_job
                .iter()
                .map(|_| "seed_job".to_string())
                .chain((0..diagnostics.aggregate_jobs.len()).map(|idx| format!("job{idx}")))
                .collect::<Vec<_>>();
            let jobs = diagnostics
                .seed_job
                .iter()
                .chain(&diagnostics.aggregate_jobs)
                .map(access_path_fields)
                .collect::<Vec<_>>();
            let mut names = Vec::new();
            for (name, _) in jobs.iter().flatten() {
                if !names.contains(name) {
                    names.push(*name);
                }
            }

            writeln!(f, "grouped={}", diagnostics.grouped)?;
            writeln!(f, "jobs={}", labels.join("; "))?;
            for name in names {
                let values = jobs
                    .iter()
                    .map(|fields| {
                        fields.iter().find(|(field, _)| *field == name).map_or_else(
                            || "none".to_string(),
                            |(_, value)| escape_tree_value(value),
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("; ");
                writeln!(f, "{name}={values}")?;
            }
            return write!(
                f,
                "query_stats={}",
                format_query_stats_explain(QueryStatsExplainSurface::RangeReduceDetail)
            );
        }
        write!(
            f,
            "KvAggregateExec: grouped={}, seed_job={}, aggregate_jobs=[{}], query_stats={}",
            self.spec.diagnostics.grouped,
            self.spec
                .diagnostics
                .seed_job
                .as_ref()
                .map(format_access_path_diagnostics)
                .unwrap_or_else(|| "none".to_string()),
            self.spec
                .diagnostics
                .aggregate_jobs
                .iter()
                .enumerate()
                .map(|(idx, diag)| format!("job{idx}{{{}}}", format_access_path_diagnostics(diag)))
                .collect::<Vec<_>>()
                .join("; "),
            format_query_stats_explain(QueryStatsExplainSurface::RangeReduceDetail)
        )
    }
}

impl ExecutionPlan for KvAggregateExec {
    fn name(&self) -> &str {
        "KvAggregateExec"
    }

    fn properties(&self) -> &Arc<PlanProperties> {
        &self.properties
    }

    fn children(&self) -> Vec<&Arc<dyn ExecutionPlan>> {
        vec![]
    }

    fn apply_expressions(
        &self,
        _f: &mut dyn FnMut(&Arc<dyn PhysicalExpr>) -> DataFusionResult<TreeNodeRecursion>,
    ) -> DataFusionResult<TreeNodeRecursion> {
        Ok(TreeNodeRecursion::Continue)
    }

    fn with_new_children(
        self: Arc<Self>,
        children: Vec<Arc<dyn ExecutionPlan>>,
    ) -> DataFusionResult<Arc<dyn ExecutionPlan>> {
        if !children.is_empty() {
            return Err(DataFusionError::Internal(
                "KvAggregateExec has no children".to_string(),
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
                "KvAggregateExec only supports 1 partition, got {partition}"
            )));
        }

        let session = read_session(context.session_config(), &self.spec.store)?;
        let source = Arc::new(self.clone());
        let baseline = BaselineMetrics::new(&self.metrics, partition);
        let decode_time = baseline.elapsed_compute().clone();
        let store_requests = MetricBuilder::new(&self.metrics).counter("store_requests", partition);
        let store_ranges = MetricBuilder::new(&self.metrics).counter("store_ranges", partition);

        // Every job's ranges go in one ReduceMany request, so the whole aggregate reads one
        // Store sequence. Only an aggregate with more ranges than a request allows sends
        // several, one after another, and each reads its own sequence. Results come back in
        // request order, job by job and range by range, so the final merge order stays stable.
        // The Store sets how many ranges it reduces at once, so `target_partitions` does not
        // limit this.
        let jobs = self
            .spec
            .seed_job
            .clone()
            .into_iter()
            .map(|job| CombinedAggregateJob {
                job,
                expr_plans: Vec::new(),
            })
            .chain(self.spec.aggregate_jobs.clone())
            .map(Arc::new)
            .collect::<Vec<_>>();
        let mut batches =
            futures::stream::iter(reduce_many_requests(&jobs, MAX_REDUCE_MANY_RANGES))
                .then(move |request| {
                    store_requests.add(1);
                    store_ranges.add(request.ranges.len());
                    execute_reduce_many(
                        session.clone(),
                        request,
                        source.clone(),
                        decode_time.clone(),
                    )
                })
                .try_flatten()
                .boxed();
        Ok(Box::pin(RecordBatchStreamAdapter::new(
            self.schema(),
            futures::stream::poll_fn(move |cx| baseline.record_poll(batches.poll_next_unpin(cx))),
        )))
    }

    fn metrics(&self) -> Option<MetricsSet> {
        Some(self.metrics.clone_inner())
    }
}

pub(crate) fn reduced_value_to_scalar(
    value: Option<KvReducedValue>,
    data_type: &DataType,
) -> DataFusionResult<ScalarValue> {
    let scalar = match (data_type, value) {
        (_, Some(KvReducedValue::Int64(v))) => ScalarValue::Int64(Some(v)),
        (_, Some(KvReducedValue::UInt64(v))) => ScalarValue::UInt64(Some(v)),
        (_, Some(KvReducedValue::Float64(v))) => ScalarValue::Float64(Some(v)),
        (_, Some(KvReducedValue::Boolean(v))) => ScalarValue::Boolean(Some(v)),
        (_, Some(KvReducedValue::Utf8(v))) => ScalarValue::Utf8(Some(v)),
        (_, Some(KvReducedValue::Date32(v))) => ScalarValue::Date32(Some(v)),
        (_, Some(KvReducedValue::Date64(v))) => ScalarValue::Date64(Some(v)),
        (DataType::Timestamp(TimeUnit::Microsecond, tz), Some(KvReducedValue::Timestamp(v))) => {
            return Ok(ScalarValue::TimestampMicrosecond(Some(v), tz.clone()));
        }
        (_, Some(KvReducedValue::Timestamp(v))) => ScalarValue::TimestampMicrosecond(Some(v), None),
        (DataType::Decimal128(precision, scale), Some(KvReducedValue::Decimal128(v))) => {
            return Ok(ScalarValue::Decimal128(Some(v), *precision, *scale));
        }
        (DataType::Decimal256(precision, scale), Some(KvReducedValue::Decimal256(v))) => {
            return Ok(ScalarValue::Decimal256(
                Some(i256::from_le_bytes(v)),
                *precision,
                *scale,
            ));
        }
        (_, Some(KvReducedValue::Decimal128(_) | KvReducedValue::Decimal256(_))) => {
            return Err(DataFusionError::Execution(format!(
                "unsupported reduced scalar conversion to {:?}",
                data_type
            )));
        }
        (_, Some(KvReducedValue::FixedSizeBinary(v))) => {
            ScalarValue::FixedSizeBinary(v.len() as i32, Some(v.to_vec()))
        }
        (_, None) => return ScalarValue::try_new_null(data_type),
    };
    cast_scalar_value(scalar, data_type)
}

pub(crate) fn cast_scalar_value(
    value: ScalarValue,
    data_type: &DataType,
) -> DataFusionResult<ScalarValue> {
    if value.data_type() == *data_type {
        return Ok(value);
    }
    value.cast_to(data_type)
}

/// One ReduceMany request: the jobs whose params it sends and its ranges, each naming the
/// index of its job.
struct PlannedReduceMany {
    /// The jobs whose params the request sends, in that order.
    jobs: Vec<Arc<CombinedAggregateJob>>,
    /// The request's ranges. Each one's `params` indexes `jobs`.
    ranges: Vec<ReduceRangeSpec>,
}

/// Puts every job's ranges, in job and then range order, into ReduceMany requests of at most
/// `max_ranges` ranges. Only a statement with more ranges than that needs a second request,
/// and each request then reads its own Store sequence. A job without ranges sends nothing.
fn reduce_many_requests(
    jobs: &[Arc<CombinedAggregateJob>],
    max_ranges: usize,
) -> Vec<PlannedReduceMany> {
    let mut requests = Vec::<PlannedReduceMany>::new();
    for job in jobs {
        // The job's index in the current request, once the request lists it.
        let mut params = None;
        for range in &job.job.ranges {
            if requests
                .last()
                .is_none_or(|request| request.ranges.len() == max_ranges)
            {
                requests.push(PlannedReduceMany {
                    jobs: Vec::new(),
                    ranges: Vec::new(),
                });
                params = None;
            }
            let request = requests.last_mut().expect("just pushed");
            let params = *params.get_or_insert_with(|| {
                request.jobs.push(job.clone());
                request.jobs.len() - 1
            });
            request.ranges.push(ReduceRangeSpec {
                start: range.start.clone(),
                end: range.end.clone(),
                params,
            });
        }
    }
    requests
}

/// Sends one ReduceMany request and decodes its frames into batches of partial states, in
/// request order.
async fn execute_reduce_many(
    session: ReadSession,
    request: PlannedReduceMany,
    source: Arc<KvAggregateExec>,
    decode_time: Time,
) -> DataFusionResult<BoxStream<'static, DataFusionResult<RecordBatch>>> {
    let params = request
        .jobs
        .iter()
        .map(|job| job.job.request.clone())
        .collect::<Vec<_>>();
    let range_jobs = Arc::new(
        request
            .ranges
            .iter()
            .map(|range| range.params)
            .collect::<Vec<_>>(),
    );
    let jobs = Arc::new(request.jobs);
    // Whether each scalar result must reach the final aggregate as its own one-row batch. The
    // scalar final aggregate sums a batch with lane-parallel kernels, so batching several
    // ranges would round a float SUM or AVG differently from adding them in request order.
    // Only float states round. Counts, integer and decimal sums, MIN and MAX come out the
    // same however the rows are batched.
    let one_row_batches = source.spec.group_count == 0
        && source
            .schema()
            .fields()
            .iter()
            .any(|field| field.data_type().is_floating());
    let frames = session
        .range_reduce_many_stream(&params, &request.ranges)
        .await
        .map_err(|error| DataFusionError::External(Box::new(error)))?;
    Ok(frames
        .map(move |frame| {
            let frame = match frame {
                Ok(frame) => frame,
                Err(error) => {
                    let error = DataFusionError::External(Box::new(error));
                    return futures::stream::once(futures::future::ready(Err(error))).left_stream();
                }
            };
            let (source, jobs, range_jobs, decode_time) = (
                source.clone(),
                jobs.clone(),
                range_jobs.clone(),
                decode_time.clone(),
            );
            // `start` is the next result to decode. `rows` is a decoded scalar batch and the
            // next of its rows to hand out.
            futures::stream::unfold((0, None::<(RecordBatch, usize)>), move |(start, rows)| {
                let _timer = decode_time.timer();
                // One-row batches are sliced from a batch decoded once, which costs less than
                // building a batch per row.
                if let Some((batch, row)) = rows {
                    if row < batch.num_rows() {
                        let one = batch.slice(row, 1);
                        return futures::future::ready(Some((
                            Ok(one),
                            (start, Some((batch, row + 1))),
                        )));
                    }
                }
                let results: &[query::ReduceManyResultView<'_>] = &frame.view().results;
                if start == results.len() {
                    return futures::future::ready(None);
                }
                // Consecutive results of one job are decoded as one batch. The grouped final
                // aggregate merges rows one at a time in order, so a grouped batch is always
                // handed on whole.
                let job_of = |index: usize| range_jobs[results[index].range as usize];
                let end = (start + 1..results.len())
                    .find(|&index| job_of(index) != job_of(start))
                    .unwrap_or(results.len());
                let step =
                    match source.decode_reduce_batch(&jobs[job_of(start)], &results[start..end]) {
                        Ok(batch) if one_row_batches && batch.num_rows() > 0 => {
                            (Ok(batch.slice(0, 1)), (end, Some((batch, 1))))
                        }
                        batch => (batch, (end, None)),
                    };
                futures::future::ready(Some(step))
            })
            .try_filter(|batch| futures::future::ready(batch.num_rows() > 0))
            .right_stream()
        })
        .flatten()
        .boxed())
}

fn decode_reduced_value(
    value: Option<&query::KvReducedValueView<'_>>,
) -> DataFusionResult<Option<KvReducedValue>> {
    value
        .map(to_domain_reduced_value_from_view)
        .transpose()
        .map_err(|error| {
            DataFusionError::Execution(format!("range reduction response decode: {error}"))
        })
}

fn reduced_count(value: Option<&query::KvReducedValueView<'_>>) -> DataFusionResult<u64> {
    match decode_reduced_value(value)? {
        Some(KvReducedValue::UInt64(count)) => Ok(count),
        _ => Err(DataFusionError::Execution(
            "count reducer returned non-UInt64 partial".to_string(),
        )),
    }
}

impl KvAggregateExec {
    /// One batch of partial states from `responses`, which all belong to `job`. Each scalar
    /// response is one row, and each group of a grouped response is one row.
    fn decode_reduce_batch(
        &self,
        job: &CombinedAggregateJob,
        responses: &[query::ReduceManyResultView<'_>],
    ) -> DataFusionResult<RecordBatch> {
        let scalar = self.spec.group_count == 0;
        for response in responses {
            if scalar
                && (!response.groups.is_empty()
                    || response.results.len() != job.job.request.reducers.len())
            {
                return Err(DataFusionError::Execution(
                    "scalar aggregate response shape mismatch".to_string(),
                ));
            }
            if !scalar && !response.results.is_empty() {
                return Err(DataFusionError::Execution(
                    "grouped aggregate job returned scalar reductions".to_string(),
                ));
            }
        }
        let groups = responses
            .iter()
            .flat_map(|response| response.groups.iter())
            .collect::<Vec<_>>();
        let row_count = if scalar {
            responses.len()
        } else {
            groups.len()
        };
        let schema = self.schema();
        if row_count == 0 {
            return Ok(RecordBatch::new_empty(schema));
        }
        for group in &groups {
            if group.group_values_present.len() != self.spec.group_count
                || group.results.len() != job.job.request.reducers.len()
                || group.group_values.len()
                    != group
                        .group_values_present
                        .iter()
                        .filter(|present| **present)
                        .count()
            {
                return Err(DataFusionError::Execution(
                    "range reduction response length mismatch".to_string(),
                ));
            }
        }
        let mut columns = Vec::with_capacity(schema.fields().len());

        // Dense key iterators advance with each group's validity flags as columns
        // are built directly from the borrowed response.
        let mut group_values = groups
            .iter()
            .map(|group| group.group_values.iter())
            .collect::<Vec<_>>();
        for (idx, field) in schema.fields()[..self.spec.group_count].iter().enumerate() {
            let values = groups
                .iter()
                .zip(&mut group_values)
                .map(|(group, values)| {
                    let value = if group.group_values_present[idx] {
                        values.next()
                    } else {
                        None
                    };
                    reduced_value_to_scalar(decode_reduced_value(value)?, field.data_type())
                })
                .collect::<DataFusionResult<Vec<_>>>()?;
            columns.push(ScalarValue::iter_to_array(values)?);
        }
        let result_value = |row: usize, reducer: usize| {
            let results = if scalar {
                &responses[row].results
            } else {
                &groups[row].results
            };
            results[reducer].value.as_option()
        };
        let mut state_columns: Vec<Option<ArrayRef>> = vec![None; self.empty_states.len()];
        for (output_idx, output) in &job.expr_plans {
            let offset = self.state_offsets[*output_idx];
            let state_idx = offset - self.spec.group_count;
            match output {
                AggregateOutputPlan::Direct { reducer_idx } => {
                    let reducer = &job.job.request.reducers[*reducer_idx];
                    let data_type = schema.field(offset).data_type();
                    let values = if matches!(
                        reducer.op,
                        RangeReduceOp::CountAll | RangeReduceOp::CountField
                    ) {
                        let counts = (0..row_count)
                            .map(|row| reduced_count(result_value(row, *reducer_idx)))
                            .collect::<DataFusionResult<Vec<_>>>()?;
                        cast_with_options(
                            &UInt64Array::from(counts),
                            data_type,
                            &DEFAULT_CAST_OPTIONS,
                        )?
                    } else {
                        let values = (0..row_count)
                            .map(|row| {
                                reduced_value_to_scalar(
                                    decode_reduced_value(result_value(row, *reducer_idx))?,
                                    data_type,
                                )
                            })
                            .collect::<DataFusionResult<Vec<_>>>()?;
                        ScalarValue::iter_to_array(values)?
                    };
                    state_columns[state_idx] = Some(values);
                }
                AggregateOutputPlan::Avg { sum_idx, count_idx } => {
                    let mut counts = Vec::with_capacity(row_count);
                    let mut sums = Vec::with_capacity(row_count);
                    for row in 0..row_count {
                        let count = reduced_count(result_value(row, *count_idx))?;
                        let sum = reduced_value_to_scalar(
                            decode_reduced_value(result_value(row, *sum_idx))?,
                            schema.field(offset + 1).data_type(),
                        )?;

                        // Native grouped AVG shares count/sum validity; a valid zero count
                        // would turn an empty group's null result into division by zero.
                        counts.push((!sum.is_null()).then_some(count));
                        sums.push(sum);
                    }
                    state_columns[state_idx] = Some(Arc::new(UInt64Array::from(counts)));
                    state_columns[state_idx + 1] = Some(ScalarValue::iter_to_array(sums)?);
                }
            }
        }

        // Jobs contribute to separate state slots; neutral states preserve seed-only groups.
        for (state, empty) in state_columns.into_iter().zip(&self.empty_states) {
            columns.push(match state {
                Some(state) => state,
                None => empty.to_array_of_size(row_count)?,
            });
        }
        RecordBatch::try_new(schema, columns).map_err(Into::into)
    }
}

pub(crate) const fn rebase_output_plan(
    output: AggregateOutputPlan,
    offset: usize,
) -> AggregateOutputPlan {
    match output {
        AggregateOutputPlan::Direct { reducer_idx } => AggregateOutputPlan::Direct {
            reducer_idx: reducer_idx + offset,
        },
        AggregateOutputPlan::Avg { sum_idx, count_idx } => AggregateOutputPlan::Avg {
            sum_idx: sum_idx + offset,
            count_idx: count_idx + offset,
        },
    }
}

pub(crate) fn combine_aggregate_jobs(exprs: Vec<AggregateExprPlan>) -> Vec<CombinedAggregateJob> {
    let mut combined: Vec<CombinedAggregateJob> = Vec::new();
    for (output_idx, expr) in exprs.into_iter().enumerate() {
        if let Some(existing) = combined
            .iter_mut()
            .find(|candidate| candidate.job.shares_request(&expr.job))
        {
            let offset = existing.job.request.reducers.len();
            let rebased_output = rebase_output_plan(expr.output, offset);
            existing
                .job
                .request
                .reducers
                .extend(expr.job.request.reducers);
            existing.expr_plans.push((output_idx, rebased_output));
        } else {
            combined.push(CombinedAggregateJob {
                job: expr.job,
                expr_plans: vec![(output_idx, expr.output)],
            });
        }
    }
    combined
}

pub(crate) fn try_build_aggregate_pushdown_spec(
    table: &KvTable,
    scan: &datafusion::logical_expr::logical_plan::TableScan,
    group_exprs: &[Expr],
    aggr_exprs: &[Expr],
    schema: &datafusion::common::DFSchemaRef,
) -> DataFusionResult<Option<AggregatePushdownSpec>> {
    let mut compiled_group_exprs = Vec::with_capacity(group_exprs.len());
    for expr in group_exprs {
        let compiled_expr = match compile_pushdown_value_expr(expr, &table.model) {
            Ok((compiled_expr, _)) => compiled_expr,
            Err(_) => return Ok(None),
        };
        compiled_group_exprs.push(compiled_expr);
    }

    let mut aggregate_exprs = Vec::new();
    let mut aggregate_diagnostics = Vec::new();
    let mut unguarded = Vec::new();
    let mut maskable = Vec::new();
    for (expr_idx, expr) in aggr_exprs.iter().enumerate() {
        let data_type = schema
            .field(group_exprs.len() + expr_idx)
            .data_type()
            .clone();
        let mut normalized = match normalize_aggregate_expr(expr, &table.model) {
            Ok(normalized) => normalized,
            Err(_) => return Ok(None),
        };
        let case_guarded = normalized.guard.is_some();

        // Native scalar aggregates filter rows before evaluating arguments, allowing
        // the same predicate to narrow the Store access path.
        if compiled_group_exprs.is_empty() {
            normalized.guard =
                conjunction(normalized.guard.into_iter().chain(normalized.filter.take()));
        }

        let mut filters = scan.filters.clone();
        if let Some(filter) = &normalized.guard {
            filters.push(filter.clone());
        }
        let Some((job, diagnostics, output)) = build_aggregate_reduce_job(
            table,
            &filters,
            &compiled_group_exprs,
            Some((&normalized, data_type.clone())),
        )?
        else {
            return Ok(None);
        };
        let Some(output) = output else {
            return Ok(None);
        };
        aggregate_exprs.push(AggregateExprPlan { job, output });
        aggregate_diagnostics.push(diagnostics);

        // A reducer filter is the worker's native aggregate FILTER. A scalar FILTER is that
        // same construct and is applied before its argument is evaluated, here and in the
        // worker. A CASE guard is a different construct. A grouped aggregate evaluates its
        // argument on every row before its filter, so a CASE guard may become a reducer
        // filter only when its argument cannot raise on the rows it excludes. Only a
        // column, a literal, or a row count qualifies.
        if normalized.guard.is_none() {
            unguarded.push(expr_idx);
        } else if (compiled_group_exprs.is_empty() && !case_guarded)
            || matches!(
                normalized.argument,
                AggregatePushdownArgument::CountAll
                    | AggregatePushdownArgument::Expr(
                        PushdownValueExpr::Column(_) | PushdownValueExpr::Literal(_)
                    )
            )
        {
            maskable.push((expr_idx, normalized, data_type));
        }
    }

    if aggregate_exprs.is_empty() && compiled_group_exprs.is_empty() {
        return Ok(None);
    }

    let mut seed_job = if !compiled_group_exprs.is_empty() && unguarded.is_empty() {
        let Some((job, diagnostics, _)) =
            build_aggregate_reduce_job(table, &scan.filters, &compiled_group_exprs, None)?
        else {
            return Ok(None);
        };
        Some((job, diagnostics))
    } else {
        None
    };

    // The seed job and the jobs of unguarded aggregates run whatever the guards select. An
    // aggregate whose guard may be a reducer filter joins one of them when its job would
    // then read the same ranges with the same grouping and row filter, so its own job is
    // never sent. The job it joins returns every group, so the seed job is not needed.
    let mut masked = Vec::new();
    for (expr_idx, mut normalized, data_type) in maskable {
        normalized.filter = conjunction(
            normalized
                .filter
                .take()
                .into_iter()
                .chain(normalized.guard.take()),
        );
        let Some((job, diagnostics, Some(output))) = build_aggregate_reduce_job(
            table,
            &scan.filters,
            &compiled_group_exprs,
            Some((&normalized, data_type)),
        )?
        else {
            continue;
        };
        if seed_job
            .iter()
            .map(|(seed, _)| seed)
            .chain(unguarded.iter().map(|&idx| &aggregate_exprs[idx].job))
            .any(|runs_anyway| runs_anyway.shares_request(&job))
        {
            masked.push((expr_idx, AggregateExprPlan { job, output }, diagnostics));
        }
    }
    if !masked.is_empty() {
        seed_job = None;
    }
    for (expr_idx, plan, diagnostics) in masked {
        aggregate_exprs[expr_idx] = plan;
        aggregate_diagnostics[expr_idx] = diagnostics;
    }

    let aggregate_jobs = combine_aggregate_jobs(aggregate_exprs);
    let aggregate_diagnostics = aggregate_jobs
        .iter()
        .map(|job| aggregate_diagnostics[job.expr_plans[0].0].clone())
        .collect();
    Ok(Some(AggregatePushdownSpec {
        store: table.store.clone(),
        group_count: compiled_group_exprs.len(),
        seed_job: seed_job.as_ref().map(|(job, _)| job.clone()),
        aggregate_jobs,
        diagnostics: AggregatePushdownDiagnostics {
            grouped: !compiled_group_exprs.is_empty(),
            seed_job: seed_job.map(|(_, diagnostics)| diagnostics),
            aggregate_jobs: aggregate_diagnostics,
        },
        schema: Arc::new(schema.as_arrow().clone()),
    }))
}

pub(crate) fn build_aggregate_reduce_job(
    table: &KvTable,
    filters: &[Expr],
    group_exprs: &[PushdownValueExpr],
    aggregate: Option<(&NormalizedAggregateExpr, DataType)>,
) -> DataFusionResult<
    Option<(
        AggregateReduceJob,
        AccessPathDiagnostics,
        Option<AggregateOutputPlan>,
    )>,
> {
    if !filters
        .iter()
        .all(|filter| QueryPredicate::supports_filter(filter, &table.model))
    {
        return Ok(None);
    }
    let predicate = QueryPredicate::from_filters(filters, &table.model);
    let aggr_expr = aggregate.as_ref().map(|(expr, _)| *expr);
    let reducer_predicate = if let Some(filter) = aggr_expr.and_then(|expr| expr.filter.as_ref()) {
        if !QueryPredicate::supports_filter(filter, &table.model) {
            return Ok(None);
        }
        Some(QueryPredicate::from_filters(
            std::slice::from_ref(filter),
            &table.model,
        ))
    } else {
        None
    };
    let required_projection =
        reduce_job_required_projection(group_exprs, aggr_expr, reducer_predicate.as_ref());
    let projection = Some(required_projection);
    let access_plan = ScanAccessPlan::new(&table.model, &projection, &predicate);
    let (ranges, access_path, constrained_prefix_len) =
        choose_aggregate_access_path(table, &predicate, &access_plan)?;
    let Some(group_by) =
        compile_group_exprs(group_exprs, &table.model, &table.index_specs, &access_path)
    else {
        return Ok(None);
    };
    let reducer_filter = if let Some(predicate) = &reducer_predicate {
        let Some(filter) =
            compile_reduce_filter(predicate, &table.model, &table.index_specs, &access_path)
        else {
            return Ok(None);
        };
        Some(filter)
    } else {
        None
    };
    let (reducers, output) = match aggregate {
        Some((expr, data_type)) => match compile_aggregate_expr(
            expr,
            &table.model,
            &table.index_specs,
            &access_path,
            data_type,
            reducer_filter,
        ) {
            Ok((reducers, output)) => (reducers, Some(output)),
            Err(_) => return Ok(None),
        },
        None => (Vec::new(), None),
    };

    // Every filter is a supported constraint, so the job's key ranges are complete, and every
    // row or index entry they hold passes the constraints they enforce. The worker checks the
    // remaining constraints alone, so it never needs a key column that the ranges enforce and a
    // worker filter cannot read. When the ranges enforce every constraint, the worker needs no
    // filter.
    let mut unenforced = predicate.clone();
    match &access_path {
        AggregateAccessPath::PrimaryKey => {
            let enforced = access_plan.primary_key_positions_enforced_by_ranges(&table.model);
            unenforced.constraints.retain(|col_idx, _| {
                table
                    .model
                    .pk_position(*col_idx)
                    .is_none_or(|pk_pos| !enforced[pk_pos])
            });
        }
        AggregateAccessPath::SecondaryIndex { spec_idx } => {
            let enforced = access_plan
                .columns_enforced_by_index_ranges(&table.model, &table.index_specs[*spec_idx]);
            unenforced
                .constraints
                .retain(|col_idx, _| !enforced[*col_idx]);
        }
    }
    let filter = if unenforced.constraints.is_empty() {
        None
    } else {
        let Some(filter) =
            compile_reduce_filter(&unenforced, &table.model, &table.index_specs, &access_path)
        else {
            return Ok(None);
        };
        Some(filter)
    };
    let diagnostics = build_aggregate_access_path_diagnostics(
        &table.model,
        &table.index_specs,
        &predicate,
        &access_path,
        &ranges,
        constrained_prefix_len,
        filter.is_none(),
    );
    Ok(Some((
        AggregateReduceJob {
            request: RangeReduceParams {
                reducers,
                group_by,
                filter,
            },
            ranges,
        },
        diagnostics,
        output,
    )))
}

pub(crate) fn choose_aggregate_access_path(
    table: &KvTable,
    predicate: &QueryPredicate,
    access_plan: &ScanAccessPlan,
) -> DataFusionResult<ChosenAggregateAccessPath> {
    // A reduction over an index must find every required value there because
    // it cannot fetch missing values from base rows.
    let max_logical_key_len = table.store.key_prefix().max_logical_key_len();
    if let Some(index_plan) = predicate.choose_index_plan(
        &table.model,
        &table.index_specs,
        access_plan,
        max_logical_key_len,
    ) {
        if !index_plan.ranges.is_empty()
            && access_plan.index_covers_required_non_pk(&table.index_specs[index_plan.spec_idx])
        {
            return Ok((
                index_plan.ranges,
                AggregateAccessPath::SecondaryIndex {
                    spec_idx: index_plan.spec_idx,
                },
                Some(index_plan.constrained_prefix_len),
            ));
        }
    }

    // Reading the primary-key family supplies all required values when no
    // covering index is selected.
    Ok((
        predicate.primary_key_ranges(&table.model, max_logical_key_len)?,
        AggregateAccessPath::PrimaryKey,
        None,
    ))
}

pub(crate) fn reduce_job_required_projection(
    group_exprs: &[PushdownValueExpr],
    aggr_expr: Option<&NormalizedAggregateExpr>,
    filter: Option<&QueryPredicate>,
) -> Vec<usize> {
    let mut cols = Vec::new();
    for group in group_exprs {
        group.collect_columns(&mut cols);
    }
    if let Some(expr) = aggr_expr {
        if let AggregatePushdownArgument::Expr(argument) = &expr.argument {
            argument.collect_columns(&mut cols);
        }
    }
    if let Some(filter) = filter {
        cols.extend(filter.constraints.keys().copied());
    }
    cols.sort_unstable();
    cols.dedup();
    cols
}

pub(crate) fn compile_group_exprs(
    group_exprs: &[PushdownValueExpr],
    model: &TableModel,
    index_specs: &[ResolvedIndexSpec],
    access_path: &AggregateAccessPath,
) -> Option<Vec<KvExpr>> {
    group_exprs
        .iter()
        .map(|group| compile_reduce_expr(group, model, index_specs, access_path))
        .collect()
}

pub(crate) fn compile_aggregate_expr(
    normalized: &NormalizedAggregateExpr,
    model: &TableModel,
    index_specs: &[ResolvedIndexSpec],
    access_path: &AggregateAccessPath,
    data_type: DataType,
    filter: Option<KvPredicate>,
) -> DataFusionResult<(Vec<RangeReducerSpec>, AggregateOutputPlan)> {
    let expr = match &normalized.argument {
        AggregatePushdownArgument::CountAll => None,
        AggregatePushdownArgument::Expr(expr) => Some(
            compile_reduce_expr(expr, model, index_specs, access_path).ok_or_else(|| {
                DataFusionError::Execution(
                    "aggregate argument is unavailable from its access path".to_string(),
                )
            })?,
        ),
    };
    if normalized.func == AggregatePushdownFunction::Avg {
        if data_type != DataType::Float64 {
            return Err(DataFusionError::Execution(
                "Store AVG requires a Float64 result".to_string(),
            ));
        }
        return Ok((
            vec![
                RangeReducerSpec {
                    op: RangeReduceOp::SumField,
                    expr: expr.clone(),
                    filter: filter.clone(),
                },
                RangeReducerSpec {
                    op: RangeReduceOp::CountField,
                    expr,
                    filter,
                },
            ],
            AggregateOutputPlan::Avg {
                sum_idx: 0,
                count_idx: 1,
            },
        ));
    }
    let op = match normalized.func {
        AggregatePushdownFunction::Count if expr.is_none() => RangeReduceOp::CountAll,
        AggregatePushdownFunction::Count => RangeReduceOp::CountField,
        AggregatePushdownFunction::Sum => RangeReduceOp::SumField,
        AggregatePushdownFunction::Min => RangeReduceOp::MinField,
        AggregatePushdownFunction::Max => RangeReduceOp::MaxField,
        AggregatePushdownFunction::Avg => unreachable!(),
    };
    Ok((
        vec![RangeReducerSpec { op, expr, filter }],
        AggregateOutputPlan::Direct { reducer_idx: 0 },
    ))
}

pub(crate) fn strip_alias_expr(expr: &Expr) -> &Expr {
    if let Expr::Alias(alias) = expr {
        return strip_alias_expr(&alias.expr);
    }
    expr
}

pub(crate) fn compile_reduce_filter(
    predicate: &QueryPredicate,
    model: &TableModel,
    index_specs: &[ResolvedIndexSpec],
    access_path: &AggregateAccessPath,
) -> Option<KvPredicate> {
    if predicate.contradiction {
        return Some(KvPredicate {
            checks: Vec::new(),
            contradiction: true,
        });
    }
    let mut cols = predicate.constraints.keys().copied().collect::<Vec<_>>();
    cols.sort_unstable();
    let mut checks = Vec::with_capacity(cols.len());
    for col_idx in cols {
        checks.push(KvPredicateCheck {
            field: aggregate_field_ref(col_idx, model, index_specs, access_path)?,
            constraint: compile_kv_predicate_constraint(predicate.constraints.get(&col_idx)?),
        });
    }
    Some(KvPredicate {
        checks,
        contradiction: false,
    })
}

pub(crate) fn compile_kv_predicate_constraint(
    constraint: &PredicateConstraint,
) -> KvPredicateConstraint {
    match constraint {
        PredicateConstraint::StringEq(value) => KvPredicateConstraint::StringEq(value.clone()),
        PredicateConstraint::BoolEq(value) => KvPredicateConstraint::BoolEq(*value),
        PredicateConstraint::FixedSizeBinaryEq(value) => {
            KvPredicateConstraint::FixedSizeBinaryEq(value.clone().into())
        }
        PredicateConstraint::IntRange { min, max } => KvPredicateConstraint::IntRange {
            min: *min,
            max: *max,
        },
        PredicateConstraint::UInt64Range { min, max } => KvPredicateConstraint::UInt64Range {
            min: *min,
            max: *max,
        },
        PredicateConstraint::FloatRange { min, max } => KvPredicateConstraint::FloatRange {
            min: *min,
            max: *max,
        },
        PredicateConstraint::Decimal128Range { min, max } => {
            KvPredicateConstraint::Decimal128Range {
                min: *min,
                max: *max,
            }
        }
        PredicateConstraint::IsNull => KvPredicateConstraint::IsNull,
        PredicateConstraint::IsNotNull => KvPredicateConstraint::IsNotNull,
        PredicateConstraint::StringIn(values) => KvPredicateConstraint::StringIn(values.clone()),
        PredicateConstraint::IntIn(values) => KvPredicateConstraint::IntIn(values.clone()),
        PredicateConstraint::UInt64In(values) => KvPredicateConstraint::UInt64In(values.clone()),
        PredicateConstraint::FixedSizeBinaryIn(values) => KvPredicateConstraint::FixedSizeBinaryIn(
            values.iter().cloned().map(Into::into).collect(),
        ),
        PredicateConstraint::Decimal256Range { min, max } => {
            KvPredicateConstraint::Decimal256Range {
                min: min.map(|v| v.to_le_bytes()),
                max: max.map(|v| v.to_le_bytes()),
            }
        }
    }
}

#[allow(deprecated)]
pub(crate) fn is_count_rows_arg(expr: &Expr) -> bool {
    matches!(expr, Expr::Wildcard { .. })
        || matches!(
            strip_alias_expr(expr),
            Expr::Literal(value, _) if !value.is_null()
        )
}

pub(crate) fn compile_pushdown_value_expr(
    expr: &Expr,
    model: &TableModel,
) -> DataFusionResult<(PushdownValueExpr, KvFieldKind)> {
    match strip_alias_expr(expr) {
        Expr::Column(column) => {
            let Some(&col_idx) = model.columns_by_name.get(&column.name) else {
                return Err(DataFusionError::Execution(format!(
                    "unknown pushdown expression column '{}'",
                    column.name
                )));
            };
            let kind = kv_field_kind(model.column(col_idx).kind).ok_or_else(|| {
                DataFusionError::Execution(format!(
                    "pushdown expression does not support column '{}'",
                    column.name
                ))
            })?;
            Ok((PushdownValueExpr::Column(col_idx), kind))
        }
        Expr::Literal(value, _) => scalar_to_reduced_literal(value)
            .ok_or_else(|| {
                DataFusionError::Execution("unsupported pushdown expression literal".to_string())
            })
            .map(|(value, kind)| (PushdownValueExpr::Literal(value), kind)),
        Expr::BinaryExpr(binary)
            if matches!(
                binary.op,
                Operator::Plus | Operator::Minus | Operator::Multiply | Operator::Divide
            ) =>
        {
            let (left, left_kind) = compile_pushdown_value_expr(binary.left.as_ref(), model)?;
            let (right, right_kind) = compile_pushdown_value_expr(binary.right.as_ref(), model)?;
            let kind = match (left_kind, right_kind) {
                (KvFieldKind::Int64, KvFieldKind::Int64) => KvFieldKind::Int64,
                (KvFieldKind::UInt64, KvFieldKind::UInt64) => KvFieldKind::UInt64,
                (KvFieldKind::Float64, KvFieldKind::Float64)
                | (KvFieldKind::Float64, KvFieldKind::Int64)
                | (KvFieldKind::Int64, KvFieldKind::Float64)
                | (KvFieldKind::Float64, KvFieldKind::UInt64)
                | (KvFieldKind::UInt64, KvFieldKind::Float64) => KvFieldKind::Float64,
                _ => {
                    return Err(DataFusionError::Execution(format!(
                        "unsupported pushdown operand types for {}",
                        binary.op
                    )))
                }
            };
            let (left, right) = (Box::new(left), Box::new(right));
            let expr = match binary.op {
                Operator::Plus => PushdownValueExpr::Add(left, right),
                Operator::Minus => PushdownValueExpr::Sub(left, right),
                Operator::Multiply => PushdownValueExpr::Mul(left, right),
                Operator::Divide => PushdownValueExpr::Div(left, right),
                _ => unreachable!(),
            };
            Ok((expr, kind))
        }
        Expr::Negative(operand) => {
            let (operand, kind) = compile_pushdown_value_expr(operand, model)?;

            // Native negation wraps an Int64 array exactly like subtracting it from zero.
            // It reports overflow for a constant operand and flips the sign of a Float64
            // zero, so neither is pushed.
            let mut columns = Vec::new();
            operand.collect_columns(&mut columns);
            if kind != KvFieldKind::Int64 || columns.is_empty() {
                return Err(DataFusionError::Execution(
                    "negation pushdown requires an Int64 operand that reads a column".to_string(),
                ));
            }
            Ok((
                PushdownValueExpr::Sub(
                    Box::new(PushdownValueExpr::Literal(KvReducedValue::Int64(0))),
                    Box::new(operand),
                ),
                KvFieldKind::Int64,
            ))
        }
        Expr::Cast(cast) => compile_pushdown_cast(&cast.expr, cast.field.data_type(), model),
        Expr::TryCast(cast) => compile_pushdown_cast(&cast.expr, cast.field.data_type(), model),
        Expr::ScalarFunction(func) => compile_pushdown_scalar_function(func, model),
        _ => Err(DataFusionError::Execution(
            "pushdown expression shape is unsupported".to_string(),
        )),
    }
}

/// Resolves aggregate-expression columns against the table schema for type checking.
#[derive(Debug)]
struct AggregateExprSchema<'a>(&'a TableModel);

impl datafusion::common::ExprSchema for AggregateExprSchema<'_> {
    fn field_from_column(
        &self,
        column: &datafusion::common::Column,
    ) -> DataFusionResult<&datafusion::arrow::datatypes::FieldRef> {
        let index = self.0.columns_by_name.get(&column.name).ok_or_else(|| {
            DataFusionError::Execution(format!("unknown aggregate column '{}'", column.name))
        })?;
        Ok(&self.0.schema.fields()[*index])
    }
}

fn compile_pushdown_cast(
    expr: &Expr,
    data_type: &DataType,
    model: &TableModel,
) -> DataFusionResult<(PushdownValueExpr, KvFieldKind)> {
    let (inner, kind) = compile_pushdown_value_expr(expr, model)?;
    let input_type = expr.get_type(&AggregateExprSchema(model))?;
    let identity = input_type == *data_type
        || match (&input_type, data_type) {
            (
                DataType::Decimal128(source_precision, source_scale),
                DataType::Decimal128(precision, scale),
            )
            | (
                DataType::Decimal256(source_precision, source_scale),
                DataType::Decimal256(precision, scale),
            ) => source_scale == scale && source_precision <= precision,
            // Arrow preserves raw values when the source already has a timezone
            (
                DataType::Timestamp(TimeUnit::Microsecond, Some(_)),
                DataType::Timestamp(TimeUnit::Microsecond, _),
            ) => true,
            _ => false,
        }
        || matches!(
            (kind, data_type),
            (
                KvFieldKind::Utf8,
                DataType::Utf8 | DataType::LargeUtf8 | DataType::Utf8View
            )
        );
    if identity {
        return Ok((inner, kind));
    }
    if *data_type == DataType::Float64 && matches!(kind, KvFieldKind::Int64 | KvFieldKind::UInt64) {
        return Ok((
            PushdownValueExpr::CastFloat64(Box::new(inner)),
            KvFieldKind::Float64,
        ));
    }
    Err(DataFusionError::Execution(
        "pushdown cast changes an unsupported type or value".to_string(),
    ))
}

pub(crate) fn compile_pushdown_scalar_function(
    func: &datafusion::logical_expr::expr::ScalarFunction,
    model: &TableModel,
) -> DataFusionResult<(PushdownValueExpr, KvFieldKind)> {
    let function = func.func.inner();
    if function
        .downcast_ref::<datafusion::functions::string::lower::LowerFunc>()
        .is_some()
    {
        if func.args.len() != 1 {
            return Err(DataFusionError::Execution(
                "lower() pushdown requires exactly one argument".to_string(),
            ));
        }
        let (inner, kind) = compile_pushdown_value_expr(&func.args[0], model)?;
        if kind != KvFieldKind::Utf8 {
            return Err(DataFusionError::Execution(
                "lower() pushdown requires Utf8 input".to_string(),
            ));
        }
        Ok((PushdownValueExpr::Lower(Box::new(inner)), KvFieldKind::Utf8))
    } else if function
        .downcast_ref::<datafusion::functions::datetime::date_trunc::DateTruncFunc>()
        .is_some()
    {
        if func.args.len() != 2 {
            return Err(DataFusionError::Execution(
                "date_trunc() pushdown requires exactly two arguments".to_string(),
            ));
        }
        let unit = extract_pushdown_string_literal(&func.args[0]).ok_or_else(|| {
            DataFusionError::Execution(
                "date_trunc() pushdown requires a string literal unit".to_string(),
            )
        })?;
        if !unit.eq_ignore_ascii_case("day") {
            return Err(DataFusionError::Execution(
                "date_trunc() pushdown only supports 'day'".to_string(),
            ));
        }
        if matches!(
            func.args[1].get_type(&AggregateExprSchema(model))?,
            DataType::Timestamp(_, Some(_))
        ) {
            return Err(DataFusionError::Execution(
                "date_trunc pushdown requires timestamps without timezone metadata".to_string(),
            ));
        }
        let (inner, kind) = compile_pushdown_value_expr(&func.args[1], model)?;
        if !matches!(
            kind,
            KvFieldKind::Date32 | KvFieldKind::Date64 | KvFieldKind::Timestamp
        ) {
            return Err(DataFusionError::Execution(
                "date_trunc('day', ...) pushdown requires Date32/Date64/Timestamp input"
                    .to_string(),
            ));
        }
        Ok((PushdownValueExpr::DateTruncDay(Box::new(inner)), kind))
    } else {
        Err(DataFusionError::Execution(format!(
            "pushdown expression does not support function '{}'",
            func.name().to_ascii_lowercase()
        )))
    }
}

pub(crate) fn scalar_to_reduced_literal(
    value: &ScalarValue,
) -> Option<(KvReducedValue, KvFieldKind)> {
    Some(match value {
        ScalarValue::Int64(Some(v)) => (KvReducedValue::Int64(*v), KvFieldKind::Int64),
        ScalarValue::UInt64(Some(v)) => (KvReducedValue::UInt64(*v), KvFieldKind::UInt64),
        ScalarValue::Float64(Some(v)) => (KvReducedValue::Float64(*v), KvFieldKind::Float64),
        ScalarValue::Boolean(Some(v)) => (KvReducedValue::Boolean(*v), KvFieldKind::Boolean),
        ScalarValue::Utf8(Some(v))
        | ScalarValue::LargeUtf8(Some(v))
        | ScalarValue::Utf8View(Some(v)) => (KvReducedValue::Utf8(v.clone()), KvFieldKind::Utf8),
        ScalarValue::Date32(Some(v)) => (KvReducedValue::Date32(*v), KvFieldKind::Date32),
        ScalarValue::Date64(Some(v)) => (KvReducedValue::Date64(*v), KvFieldKind::Date64),
        ScalarValue::TimestampMicrosecond(Some(v), _) => {
            (KvReducedValue::Timestamp(*v), KvFieldKind::Timestamp)
        }
        _ => return None,
    })
}

pub(crate) fn extract_pushdown_string_literal(expr: &Expr) -> Option<String> {
    match strip_alias_expr(expr) {
        Expr::Literal(value, _) => scalar_to_string(value),
        _ => None,
    }
}

pub(crate) fn normalize_aggregate_expr(
    expr: &Expr,
    model: &TableModel,
) -> DataFusionResult<NormalizedAggregateExpr> {
    let expr = strip_alias_expr(expr);
    let Expr::AggregateFunction(agg) = expr else {
        return Err(DataFusionError::Execution(
            "aggregate pushdown only supports aggregate-function expressions".to_string(),
        ));
    };
    if agg.params.distinct || !agg.params.order_by.is_empty() {
        return Err(DataFusionError::Execution(
            "aggregate pushdown does not support DISTINCT/ORDER BY".to_string(),
        ));
    }
    if agg.params.args.len() != 1 {
        return Err(DataFusionError::Execution(
            "aggregate pushdown requires exactly one aggregate argument".to_string(),
        ));
    }

    let explicit_filter = agg
        .params
        .filter
        .as_ref()
        .map(|filter| strip_alias_expr(filter.as_ref()).clone());

    let function = agg.func.inner();
    let func = if function.downcast_ref::<Count>().is_some() {
        AggregatePushdownFunction::Count
    } else if function.downcast_ref::<Sum>().is_some() {
        AggregatePushdownFunction::Sum
    } else if function.downcast_ref::<Min>().is_some() {
        AggregatePushdownFunction::Min
    } else if function.downcast_ref::<Max>().is_some() {
        AggregatePushdownFunction::Max
    } else if function.downcast_ref::<Avg>().is_some() {
        AggregatePushdownFunction::Avg
    } else {
        return Err(DataFusionError::Execution(format!(
            "aggregate pushdown does not support function '{}'",
            agg.func.name()
        )));
    };
    let (argument, case_filter) = normalize_aggregate_argument(func, &agg.params.args[0], model)?;

    Ok(NormalizedAggregateExpr {
        func,
        argument,
        filter: explicit_filter,
        guard: case_filter,
    })
}

pub(crate) fn normalize_aggregate_argument(
    func: AggregatePushdownFunction,
    arg: &Expr,
    model: &TableModel,
) -> DataFusionResult<(AggregatePushdownArgument, Option<Expr>)> {
    if func == AggregatePushdownFunction::Count && is_count_rows_arg(arg) {
        return Ok((AggregatePushdownArgument::CountAll, None));
    }
    if let Some((argument, filter)) = normalize_case_aggregate_argument(func, arg, model) {
        return Ok((argument, Some(filter)));
    }
    Ok((
        AggregatePushdownArgument::Expr(compile_pushdown_value_expr(arg, model)?.0),
        None,
    ))
}

pub(crate) fn normalize_case_aggregate_argument(
    func: AggregatePushdownFunction,
    arg: &Expr,
    model: &TableModel,
) -> Option<(AggregatePushdownArgument, Expr)> {
    let (inner, cast) = match strip_alias_expr(arg) {
        Expr::Cast(cast) => (cast.expr.as_ref(), Some((cast.field.data_type(), false))),
        Expr::TryCast(cast) => (cast.expr.as_ref(), Some((cast.field.data_type(), true))),
        expr => (expr, None),
    };
    let Expr::Case(case) = strip_alias_expr(inner) else {
        return None;
    };
    if case.when_then_expr.is_empty() {
        return None;
    }

    // A missing or literal-null ELSE contributes no aggregate value, including
    // when the CASE result is cast. Other fallbacks need native evaluation.
    if case
        .else_expr
        .as_deref()
        .is_some_and(|expr| !aggregate_literal(expr).is_some_and(ScalarValue::is_null))
    {
        return None;
    }

    let mut argument = None;
    let mut filter = None;
    for (when_expr, then_expr) in &case.when_then_expr {
        let casted = cast.map(|(data_type, try_cast)| {
            if try_cast {
                Expr::TryCast(datafusion::logical_expr::TryCast::new(
                    then_expr.clone(),
                    data_type.clone(),
                ))
            } else {
                Expr::Cast(datafusion::logical_expr::Cast::new(
                    then_expr.clone(),
                    data_type.clone(),
                ))
            }
        });
        let branch_argument =
            normalize_case_then_expr(func, casted.as_ref().unwrap_or(then_expr), model).ok()?;
        if let Some(ref current) = argument {
            if current != &branch_argument {
                return None;
            }
        } else {
            argument = Some(branch_argument);
        }
        let branch_filter = build_case_branch_filter(case.expr.as_deref(), when_expr.as_ref());
        filter = disjunction(filter.into_iter().chain(Some(branch_filter)));
    }

    Some((argument?, filter?))
}

pub(crate) fn normalize_case_then_expr(
    func: AggregatePushdownFunction,
    expr: &Expr,
    model: &TableModel,
) -> DataFusionResult<AggregatePushdownArgument> {
    match func {
        AggregatePushdownFunction::Count => {
            if aggregate_non_null_literal(expr).is_some() {
                Ok(AggregatePushdownArgument::CountAll)
            } else if let Ok((compiled_expr, _)) = compile_pushdown_value_expr(expr, model) {
                Ok(AggregatePushdownArgument::Expr(compiled_expr))
            } else {
                Err(DataFusionError::Execution(
                    "count pushdown case branch must yield a supported expression or non-null literal"
                        .to_string(),
                ))
            }
        }
        AggregatePushdownFunction::Sum
        | AggregatePushdownFunction::Min
        | AggregatePushdownFunction::Max
        | AggregatePushdownFunction::Avg => Ok(AggregatePushdownArgument::Expr(
            compile_pushdown_value_expr(expr, model)?.0,
        )),
    }
}

pub(crate) fn build_case_branch_filter(case_expr: Option<&Expr>, when_expr: &Expr) -> Expr {
    match case_expr {
        Some(base_expr) => Expr::BinaryExpr(datafusion::logical_expr::BinaryExpr {
            left: Box::new(strip_alias_expr(base_expr).clone()),
            op: Operator::Eq,
            right: Box::new(strip_alias_expr(when_expr).clone()),
        }),
        None => strip_alias_expr(when_expr).clone(),
    }
}

pub(crate) fn aggregate_non_null_literal(expr: &Expr) -> Option<&ScalarValue> {
    aggregate_literal(expr).filter(|value| !value.is_null())
}

pub(crate) fn aggregate_literal(expr: &Expr) -> Option<&ScalarValue> {
    match strip_alias_expr(expr) {
        Expr::Literal(value, _) => Some(value),
        _ => None,
    }
}

pub(crate) fn aggregate_field_ref(
    col_idx: usize,
    model: &TableModel,
    index_specs: &[ResolvedIndexSpec],
    access_path: &AggregateAccessPath,
) -> Option<KvFieldRef> {
    match access_path {
        AggregateAccessPath::PrimaryKey => base_row_field_ref(col_idx, model),
        AggregateAccessPath::SecondaryIndex { spec_idx } => {
            index_row_field_ref(col_idx, model, &index_specs[*spec_idx])
        }
    }
}

pub(crate) fn compile_reduce_expr(
    expr: &PushdownValueExpr,
    model: &TableModel,
    index_specs: &[ResolvedIndexSpec],
    access_path: &AggregateAccessPath,
) -> Option<KvExpr> {
    match expr {
        PushdownValueExpr::Column(col_idx) => {
            aggregate_field_ref(*col_idx, model, index_specs, access_path).map(KvExpr::Field)
        }
        PushdownValueExpr::Literal(value) => Some(KvExpr::Literal(value.clone())),
        PushdownValueExpr::Add(left, right) => Some(KvExpr::Add(
            Box::new(compile_reduce_expr(left, model, index_specs, access_path)?),
            Box::new(compile_reduce_expr(right, model, index_specs, access_path)?),
        )),
        PushdownValueExpr::Sub(left, right) => Some(KvExpr::Sub(
            Box::new(compile_reduce_expr(left, model, index_specs, access_path)?),
            Box::new(compile_reduce_expr(right, model, index_specs, access_path)?),
        )),
        PushdownValueExpr::Mul(left, right) => Some(KvExpr::Mul(
            Box::new(compile_reduce_expr(left, model, index_specs, access_path)?),
            Box::new(compile_reduce_expr(right, model, index_specs, access_path)?),
        )),
        PushdownValueExpr::Div(left, right) => Some(KvExpr::Div(
            Box::new(compile_reduce_expr(left, model, index_specs, access_path)?),
            Box::new(compile_reduce_expr(right, model, index_specs, access_path)?),
        )),
        PushdownValueExpr::CastFloat64(inner) => Some(KvExpr::CastFloat64(Box::new(
            compile_reduce_expr(inner, model, index_specs, access_path)?,
        ))),
        PushdownValueExpr::Lower(inner) => Some(KvExpr::Lower(Box::new(compile_reduce_expr(
            inner,
            model,
            index_specs,
            access_path,
        )?))),
        PushdownValueExpr::DateTruncDay(inner) => Some(KvExpr::DateTruncDay(Box::new(
            compile_reduce_expr(inner, model, index_specs, access_path)?,
        ))),
    }
}

pub(crate) fn base_row_field_ref(col_idx: usize, model: &TableModel) -> Option<KvFieldRef> {
    if let Some(pk_pos) = model.pk_position(col_idx) {
        if model.primary_key_kinds[..=pk_pos]
            .iter()
            .any(|kind| kind.fixed_key_width().is_none())
        {
            return None;
        }
        let byte_offset = PRIMARY_KEY_BYTE_OFFSET
            + model.primary_key_kinds[..pk_pos]
                .iter()
                .map(|kind| kind.key_width())
                .sum::<usize>();
        Some(KvFieldRef::Key {
            byte_offset: u16::try_from(byte_offset).ok()?,
            kind: kv_field_kind(model.column(col_idx).kind)?,
        })
    } else {
        Some(KvFieldRef::Value {
            index: u16::try_from(col_idx).ok()?,
            kind: kv_field_kind(model.column(col_idx).kind)?,
            nullable: model.column(col_idx).nullable,
        })
    }
}

pub(crate) fn pk_field_ref_for_secondary_index(
    pk_pos: usize,
    model: &TableModel,
    spec: &ResolvedIndexSpec,
) -> Option<KvFieldRef> {
    if spec
        .key_columns
        .iter()
        .any(|idx| model.column(*idx).kind.fixed_key_width().is_none())
        || model.primary_key_kinds[..=pk_pos]
            .iter()
            .any(|kind| kind.fixed_key_width().is_none())
    {
        return None;
    }
    let byte_offset = INDEX_KEY_BYTE_OFFSET
        + spec.key_columns_width
        + model.primary_key_kinds[..pk_pos]
            .iter()
            .map(|kind| kind.key_width())
            .sum::<usize>();
    Some(KvFieldRef::Key {
        byte_offset: u16::try_from(byte_offset).ok()?,
        kind: kv_field_kind(*model.primary_key_kinds.get(pk_pos)?)?,
    })
}

pub(crate) fn index_row_field_ref(
    col_idx: usize,
    model: &TableModel,
    spec: &ResolvedIndexSpec,
) -> Option<KvFieldRef> {
    if let Some(pos) = spec
        .key_columns
        .iter()
        .position(|candidate| *candidate == col_idx)
    {
        return match spec.layout {
            IndexLayout::Lexicographic => {
                if spec.key_columns[..=pos]
                    .iter()
                    .any(|idx| model.column(*idx).kind.fixed_key_width().is_none())
                {
                    if !spec.value_column_mask[col_idx] {
                        return None;
                    }
                    return Some(KvFieldRef::Value {
                        index: u16::try_from(col_idx).ok()?,
                        kind: kv_field_kind(model.column(col_idx).kind)?,
                        nullable: model.column(col_idx).nullable,
                    });
                }
                let byte_offset = INDEX_KEY_BYTE_OFFSET
                    + spec.key_columns[..pos]
                        .iter()
                        .map(|idx| model.column(*idx).kind.key_width())
                        .sum::<usize>();
                Some(KvFieldRef::Key {
                    byte_offset: u16::try_from(byte_offset).ok()?,
                    kind: kv_field_kind(model.column(col_idx).kind)?,
                })
            }
            IndexLayout::ZOrder => Some(KvFieldRef::ZOrderKey {
                bit_offset: u16::try_from(INDEX_KEY_BYTE_OFFSET * 8).ok()?,
                field_position: u8::try_from(pos).ok()?,
                field_widths: spec
                    .key_columns
                    .iter()
                    .map(|idx| u8::try_from(model.column(*idx).kind.key_width()).ok())
                    .collect::<Option<Vec<_>>>()?,
                kind: kv_field_kind(model.column(col_idx).kind)?,
            }),
        };
    }
    if let Some(pk_pos) = model.pk_position(col_idx) {
        return pk_field_ref_for_secondary_index(pk_pos, model, spec);
    }
    if spec.value_column_mask[col_idx] {
        return Some(KvFieldRef::Value {
            index: u16::try_from(col_idx).ok()?,
            kind: kv_field_kind(model.column(col_idx).kind)?,
            nullable: model.column(col_idx).nullable,
        });
    }
    None
}

pub(crate) fn kv_field_kind(kind: ColumnKind) -> Option<KvFieldKind> {
    match kind {
        ColumnKind::Int64 => Some(KvFieldKind::Int64),
        ColumnKind::UInt64 => Some(KvFieldKind::UInt64),
        ColumnKind::Float64 => Some(KvFieldKind::Float64),
        ColumnKind::Boolean => Some(KvFieldKind::Boolean),
        ColumnKind::Utf8 => Some(KvFieldKind::Utf8),
        ColumnKind::Date32 => Some(KvFieldKind::Date32),
        ColumnKind::Date64 => Some(KvFieldKind::Date64),
        ColumnKind::Timestamp => Some(KvFieldKind::Timestamp),
        ColumnKind::FixedSizeBinary(width) => {
            Some(KvFieldKind::FixedSizeBinary(u8::try_from(width).ok()?))
        }
        ColumnKind::Decimal128 => Some(KvFieldKind::Decimal128),
        ColumnKind::Decimal256 => Some(KvFieldKind::Decimal256),
        ColumnKind::Binary => None,
        ColumnKind::List(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        extract::Request,
        middleware::Next,
        response::Response,
        serve::{Listener, ListenerExt},
        Router,
    };
    use buffa::Message;
    use bytes::Bytes;
    use datafusion::{
        arrow::array::{
            ArrayRef, Decimal128Array, FixedSizeBinaryBuilder, Float64Array, Int64Array,
            StringArray, UInt64Array,
        },
        datasource::MemTable,
        physical_plan::metrics::MetricValue,
        prelude::SessionContext as DataFusionSessionContext,
    };
    use exoware_sdk::{
        transport::set_tcp_nodelay, RangeReduceGroup, RangeReduceResponse, RangeReduceResult,
        StoreClient,
    };
    use exoware_server::{
        Query, QueryExtra, QueryResult, QueryState, RangeScan, RangeScanBatch, RangeScanResult,
        Sequence,
    };
    use std::{
        collections::BTreeMap,
        sync::{
            atomic::{AtomicUsize, Ordering as AtomicOrdering},
            Mutex,
        },
    };

    #[test]
    fn reduce_many_requests_keep_order_and_restart_params_per_request() {
        // A job's reducer count tells it apart in the output.
        let job = |ranges: u8| {
            Arc::new(CombinedAggregateJob {
                job: AggregateReduceJob {
                    request: RangeReduceParams {
                        reducers: vec![
                            RangeReducerSpec {
                                op: RangeReduceOp::CountAll,
                                expr: None,
                                filter: None,
                            };
                            usize::from(ranges) + 1
                        ],
                        group_by: Vec::new(),
                        filter: None,
                    },
                    ranges: (0..ranges)
                        .map(|key| KeyRange {
                            start: Bytes::from(vec![key]),
                            end: Bytes::from(vec![key]),
                        })
                        .collect(),
                },
                expr_plans: Vec::new(),
            })
        };
        let summary = |requests: &[PlannedReduceMany]| {
            requests
                .iter()
                .map(|request| {
                    request
                        .ranges
                        .iter()
                        .map(|range| {
                            (
                                request.jobs[range.params].job.request.reducers.len(),
                                range.start[0],
                            )
                        })
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>()
        };

        // A range cap of 2 splits a job across requests. Each request lists only the jobs
        // it uses, so params indexes start again at 0, and a job without ranges is skipped.
        let jobs = [job(3), job(0), job(2)];
        let requests = reduce_many_requests(&jobs, 2);
        assert_eq!(
            summary(&requests),
            [vec![(4, 0), (4, 1)], vec![(4, 2), (3, 0)], vec![(3, 1)]]
        );
        assert_eq!(
            requests
                .iter()
                .map(|request| request.jobs.len())
                .collect::<Vec<_>>(),
            [1, 2, 1]
        );

        assert!(reduce_many_requests(&[job(0)], 2).is_empty());
        assert_eq!(reduce_many_requests(&jobs, MAX_REDUCE_MANY_RANGES).len(), 1);
    }

    #[tokio::test]
    async fn an_aggregate_with_more_ranges_than_a_request_holds_sends_two() {
        let fixture = Fixture::new().await;
        let buckets = MAX_REDUCE_MANY_RANGES as i64 + 1;
        fixture
            .install_float_ranges(
                &(0..buckets)
                    .map(|bucket| (bucket, 1, Some(bucket % 2), 1, Some(1.0)))
                    .collect::<Vec<_>>(),
            )
            .await;
        let list = (0..buckets)
            .map(|bucket| bucket.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!("SELECT COUNT(*) FROM float_ranges WHERE bucket IN ({list})");
        fixture.rows.paths.lock().unwrap().clear();
        fixture.rows.reductions.lock().unwrap().clear();
        let initial_floor = fixture.context.read_session().min_sequence_number();
        let actual = values(fixture.context.datafusion(), &sql).await.unwrap();
        assert_eq!(actual, vec![vec![ScalarValue::Int64(Some(buckets))]]);
        let paths = fixture.rows.paths.lock().unwrap();
        assert_eq!(paths.len(), 2, "{paths:?}");
        assert!(paths.iter().all(|path| path.ends_with("/ReduceMany")));
        // The second request holds the one range left over, and carries the sequence the
        // first one read at.
        let floors = fixture
            .rows
            .reductions
            .lock()
            .unwrap()
            .iter()
            .map(|range| range.min_sequence_number)
            .collect::<Vec<_>>();
        assert_eq!(floors.len(), buckets as usize);
        let (first, second) = floors.split_at(MAX_REDUCE_MANY_RANGES);
        assert!(first.iter().all(|floor| *floor == initial_floor));
        assert_eq!(second, [Some(7)]);
    }

    #[tokio::test]
    async fn scalar_float_sums_add_ranges_in_request_order() {
        let fixture = Fixture::new().await;
        // Large values cancel only when added in order. 1e16 + 1 rounds back to 1e16.
        let pattern = [1e16, 1.0, -1e16, 1.0];
        let values_in_order = (0..32).map(|i| pattern[i % 4]).collect::<Vec<f64>>();
        fixture
            .install_float_ranges(
                &values_in_order
                    .iter()
                    .enumerate()
                    .map(|(bucket, value)| (bucket as i64, 1, Some(1), 1, Some(*value)))
                    .collect::<Vec<_>>(),
            )
            .await;
        let in_order = values_in_order.iter().fold(0.0, |sum, value| sum + value);
        let one_batch =
            datafusion::arrow::compute::sum(&Float64Array::from(values_in_order.clone())).unwrap();
        assert_ne!(
            in_order, one_batch,
            "the test must tell the two orders apart"
        );
        let buckets = (0..32)
            .map(|bucket| bucket.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!("SELECT SUM(value) FROM float_ranges WHERE bucket IN ({buckets})");
        let actual = values(fixture.context.datafusion(), &sql).await.unwrap();
        assert_eq!(actual, vec![vec![ScalarValue::Float64(Some(in_order))]]);
        assert_eq!(
            fixture
                .rows
                .paths
                .lock()
                .unwrap()
                .iter()
                .filter(|path| path.ends_with("/ReduceMany"))
                .count(),
            1
        );
    }

    #[derive(Default)]
    struct Rows {
        values: Mutex<BTreeMap<Bytes, Bytes>>,
        paths: Mutex<Vec<String>>,
        reductions: Mutex<Vec<exoware_sdk::query::ReduceRequest>>,
        scanned_rows: Arc<AtomicUsize>,
    }

    impl Sequence for Rows {
        fn current_sequence(&self) -> u64 {
            7
        }
    }

    struct Cursor {
        rows: std::vec::IntoIter<(Bytes, Bytes)>,
        /// For a `range_scan_many` cursor, the scan counter its rows join on the first pull,
        /// as a real backend reads a range only when pulled.
        uncounted: Option<Arc<AtomicUsize>>,
    }

    impl RangeScan for Cursor {
        async fn next_batch_bounded(
            &mut self,
            max_items: usize,
            _target_bytes: usize,
        ) -> Result<RangeScanBatch, String> {
            if let Some(scanned) = self.uncounted.take() {
                scanned.fetch_add(self.rows.len(), AtomicOrdering::Relaxed);
            }
            Ok(RangeScanBatch {
                rows: self.rows.by_ref().take(max_items).collect(),
                extra: QueryExtra::new(),
            })
        }
    }

    impl Query for Rows {
        type RangeScan = Cursor;

        async fn get(&self, key: Bytes) -> Result<QueryResult<Option<Bytes>>, String> {
            let sequence_number = self.current_sequence();
            Ok(QueryResult {
                value: self.values.lock().unwrap().get(&key).cloned(),
                sequence_number,
                extra: QueryExtra::new(),
            })
        }

        async fn get_many(
            &self,
            keys: Vec<Bytes>,
        ) -> Result<QueryResult<Vec<(Bytes, Option<Bytes>)>>, String> {
            let sequence_number = self.current_sequence();
            let values = self.values.lock().unwrap();
            Ok(QueryResult {
                value: keys
                    .into_iter()
                    .map(|key| {
                        let value = values.get(&key).cloned();
                        (key, value)
                    })
                    .collect(),
                sequence_number,
                extra: QueryExtra::new(),
            })
        }

        async fn range_scan_many(
            &self,
            ranges: Vec<exoware_server::ScanRange>,
        ) -> Result<exoware_server::RangeScanManyResult<Self::RangeScan>, String> {
            // Test data only changes between queries, so each range's own scan reads the
            // same state. ReduceMany reaches this through the server. A range counts as
            // scanned once its cursor is pulled.
            let sequence_number = self.current_sequence();
            let mut scans = Vec::with_capacity(ranges.len());
            for range in ranges {
                let rows = self.range_rows(range.start, range.end, range.limit, range.forward);
                scans.push(Cursor {
                    rows: rows.into_iter(),
                    uncounted: Some(self.scanned_rows.clone()),
                });
            }
            Ok(exoware_server::RangeScanManyResult {
                scans,
                sequence_number,
            })
        }

        async fn range_scan(
            &self,
            start: Bytes,
            end: Bytes,
            limit: usize,
            forward: bool,
        ) -> Result<RangeScanResult<Cursor>, String> {
            let sequence_number = self.current_sequence();
            let rows = self.range_rows(start, end, limit, forward);
            self.scanned_rows
                .fetch_add(rows.len(), AtomicOrdering::Relaxed);
            Ok(RangeScanResult {
                scan: Cursor {
                    rows: rows.into_iter(),
                    uncounted: None,
                },
                sequence_number,
            })
        }
    }

    impl Rows {
        /// The rows a scan of this range returns.
        fn range_rows(
            &self,
            start: Bytes,
            end: Bytes,
            limit: usize,
            forward: bool,
        ) -> Vec<(Bytes, Bytes)> {
            let mut rows = self
                .values
                .lock()
                .unwrap()
                .iter()
                .filter(|(key, _)| **key >= start && (end.is_empty() || **key <= end))
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect::<Vec<_>>();
            if !forward {
                rows.reverse();
            }
            rows.truncate(limit);
            rows
        }
    }

    type FloatRangeRow = (i64, i64, Option<i64>, i64, Option<f64>);

    struct Fixture {
        context: crate::SqlContext,
        native: DataFusionSessionContext,
        store: PrefixedStoreClient,
        rows: Arc<Rows>,
        server: tokio::task::JoinHandle<()>,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            self.server.abort();
        }
    }

    impl Fixture {
        async fn new() -> Self {
            Self::with_amounts([Some(10), Some(30), None, Some(20)]).await
        }

        async fn with_amounts(amounts: [Option<i64>; 4]) -> Self {
            let rows = Arc::new(Rows::default());
            let observed = rows.clone();
            let app = Router::new()
                .fallback_service(exoware_server::query_service(QueryState::new(rows.clone())))
                .layer(axum::middleware::from_fn(
                    move |request: Request, next: Next| {
                        let observed = observed.clone();
                        async move {
                            observed
                                .paths
                                .lock()
                                .unwrap()
                                .push(request.uri().path().to_string());
                            let path = request.uri().path().to_string();
                            let request = if path.ends_with("/Reduce")
                                || path.ends_with("/ReduceMany")
                            {
                                let (parts, body) = request.into_parts();
                                let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
                                let mut reductions = observed.reductions.lock().unwrap();
                                if path.ends_with("/Reduce") {
                                    reductions.push(crate::tests::decode_reduce_request(&body));
                                } else {
                                    reductions
                                        .extend(crate::tests::decode_reduce_many_request(&body));
                                }
                                drop(reductions);
                                Request::from_parts(parts, axum::body::Body::from(body))
                            } else {
                                request
                            };
                            let response: Response = next.run(request).await;
                            response
                        }
                    },
                ));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .unwrap()
                .tap_io(set_tcp_nodelay);
            let url = format!("http://{}", listener.local_addr().unwrap());
            let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let store = StoreClient::new(&url).unprefixed();
            let context = crate::SqlContext::new(store.clone());
            let schema = crate::KvSchema::new(store.clone())
                .table(
                    "orders",
                    vec![
                        TableColumnConfig::new("id", DataType::Int64, false),
                        TableColumnConfig::new("region", DataType::Utf8, true),
                        TableColumnConfig::new("status", DataType::Utf8, false),
                        TableColumnConfig::new("amount", DataType::Int64, true),
                    ],
                    vec!["id".to_string()],
                    vec![],
                )
                .unwrap();
            context.register_schema(schema).unwrap();
            let provider = context.table_provider("orders").await.unwrap();
            let model = &provider.downcast_ref::<KvTable>().unwrap().model;
            let regions = [Some("east"), Some("east"), Some("west"), None];
            let statuses = ["open", "closed", "closed", "open"];
            for idx in 0..4 {
                let row = KvRow {
                    values: vec![
                        CellValue::Int64(idx as i64 + 1),
                        regions[idx]
                            .map(|s| CellValue::Utf8(s.to_string()))
                            .unwrap_or(CellValue::Null),
                        CellValue::Utf8(statuses[idx].to_string()),
                        amounts[idx]
                            .map(CellValue::Int64)
                            .unwrap_or(CellValue::Null),
                    ],
                };
                let key = crate::codec::encode_primary_key_from_row(0, &row, model).unwrap();
                let value = crate::writer::encode_base_row_value(&row, model).unwrap();
                rows.values.lock().unwrap().insert(key, value);
            }
            let batch = RecordBatch::try_new(
                model.schema.clone(),
                vec![
                    Arc::new(Int64Array::from(vec![1, 2, 3, 4])),
                    Arc::new(StringArray::from(regions.to_vec())),
                    Arc::new(StringArray::from(statuses.to_vec())),
                    Arc::new(Int64Array::from(amounts.to_vec())),
                ],
            )
            .unwrap();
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
                store,
                rows,
                server,
            }
        }

        async fn install_indexed_table(
            &self,
            name: &str,
            columns: Vec<TableColumnConfig>,
            primary_key: &[&str],
            indexes: Vec<IndexSpec>,
            rows: Vec<KvRow>,
            arrays: Vec<ArrayRef>,
        ) {
            let provider = self.context.table_provider("orders").await.unwrap();
            let store = provider.downcast_ref::<KvTable>().unwrap().store.clone();
            let schema = crate::KvSchema::new(store)
                .table(
                    name,
                    columns,
                    primary_key.iter().map(|name| name.to_string()).collect(),
                    indexes,
                )
                .unwrap();
            self.context.register_schema(schema).unwrap();
            let provider = self.context.table_provider(name).await.unwrap();
            let table = provider.downcast_ref::<KvTable>().unwrap();
            let mut stored = self.rows.values.lock().unwrap();
            stored.clear();
            for row in rows {
                stored.insert(
                    crate::codec::encode_primary_key_from_row(0, &row, &table.model).unwrap(),
                    crate::writer::encode_base_row_value(&row, &table.model).unwrap(),
                );
                for spec in table.index_specs.iter() {
                    stored.insert(
                        crate::codec::encode_secondary_index_key(0, spec, &table.model, &row)
                            .unwrap(),
                        crate::writer::encode_secondary_index_value(&row, &table.model, spec)
                            .unwrap(),
                    );
                }
            }
            drop(stored);
            let batch = RecordBatch::try_new(table.model.schema.clone(), arrays).unwrap();
            self.native
                .register_table(
                    name,
                    Arc::new(MemTable::try_new(batch.schema(), vec![vec![batch]]).unwrap()),
                )
                .unwrap();
        }

        async fn replace_value_column(
            &self,
            data_type: DataType,
            values: Vec<CellValue>,
            array: ArrayRef,
        ) {
            let provider = self.context.table_provider("orders").await.unwrap();
            let store = provider.downcast_ref::<KvTable>().unwrap().store.clone();
            let schema = crate::KvSchema::new(store)
                .table(
                    "numbers",
                    vec![
                        TableColumnConfig::new("id", DataType::Int64, false),
                        TableColumnConfig::new("value", data_type, true),
                    ],
                    vec!["id".to_string()],
                    vec![],
                )
                .unwrap();
            self.context.register_schema(schema).unwrap();
            let provider = self.context.table_provider("numbers").await.unwrap();
            let model = &provider.downcast_ref::<KvTable>().unwrap().model;
            let mut stored = self.rows.values.lock().unwrap();
            stored.clear();
            for (idx, value) in values.into_iter().enumerate() {
                let row = KvRow {
                    values: vec![CellValue::Int64(idx as i64), value],
                };
                stored.insert(
                    crate::codec::encode_primary_key_from_row(0, &row, model).unwrap(),
                    crate::writer::encode_base_row_value(&row, model).unwrap(),
                );
            }
            let batch = RecordBatch::try_new(
                model.schema.clone(),
                vec![
                    Arc::new(Int64Array::from_iter_values(0..array.len() as i64)),
                    array,
                ],
            )
            .unwrap();
            self.native
                .register_table(
                    "numbers",
                    Arc::new(MemTable::try_new(batch.schema(), vec![vec![batch]]).unwrap()),
                )
                .unwrap();
        }

        async fn install_float_ranges(&self, rows: &[FloatRangeRow]) -> RecordBatch {
            let arrays: Vec<ArrayRef> = vec![
                Arc::new(Int64Array::from_iter_values(rows.iter().map(|row| row.0))),
                Arc::new(Int64Array::from_iter_values(rows.iter().map(|row| row.1))),
                Arc::new(Int64Array::from_iter(rows.iter().map(|row| row.2))),
                Arc::new(Int64Array::from_iter_values(rows.iter().map(|row| row.3))),
                Arc::new(Float64Array::from_iter(rows.iter().map(|row| row.4))),
            ];
            self.install_indexed_table(
                "float_ranges",
                vec![
                    TableColumnConfig::new("bucket", DataType::Int64, false),
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("category", DataType::Int64, true),
                    TableColumnConfig::new("flag", DataType::Int64, false),
                    TableColumnConfig::new("value", DataType::Float64, true),
                ],
                &["bucket", "id"],
                vec![],
                rows.iter()
                    .map(|&(bucket, id, category, flag, value)| KvRow {
                        values: vec![
                            CellValue::Int64(bucket),
                            CellValue::Int64(id),
                            category.map(CellValue::Int64).unwrap_or(CellValue::Null),
                            CellValue::Int64(flag),
                            value.map(CellValue::Float64).unwrap_or(CellValue::Null),
                        ],
                    })
                    .collect(),
                arrays.clone(),
            )
            .await;
            let schema = self
                .native
                .table_provider("float_ranges")
                .await
                .unwrap()
                .schema();
            RecordBatch::try_new(schema, arrays).unwrap()
        }

        fn assert_range_jobs(&self, range_count: usize, jobs: usize, scanned_rows: usize) {
            let requests = self.rows.reductions.lock().unwrap();
            let mut ranges = BTreeMap::new();
            for request in requests.iter() {
                *ranges
                    .entry((request.start.clone(), request.end.clone()))
                    .or_insert(0) += 1;
            }
            assert_eq!(ranges.len(), range_count, "{requests:?}");
            assert!(ranges.values().all(|count| *count == jobs), "{requests:?}");
            let bounds = ranges.keys().collect::<Vec<_>>();
            assert!(
                bounds.windows(2).all(|pair| pair[0].1 < pair[1].0),
                "{requests:?}"
            );
            assert_eq!(
                self.rows.scanned_rows.load(AtomicOrdering::Relaxed),
                scanned_rows
            );
        }

        /// Checks that the Store reduces the query without a row scan and matches native
        /// DataFusion. The number of reductions is left open.
        async fn check_reduced(&self, sql: &str) {
            let expected = values(&self.native, sql).await.unwrap();
            self.rows.paths.lock().unwrap().clear();
            let actual = values(self.context.datafusion(), sql).await.unwrap();
            assert_eq!(actual, expected, "{sql}");
            let paths = self.rows.paths.lock().unwrap();
            assert!(
                !paths.is_empty() && paths.iter().all(|path| path.ends_with("/ReduceMany")),
                "the Store must reduce the query without scanning rows: {sql}: {paths:?}"
            );
        }

        async fn check(&self, sql: &str, reductions: usize) {
            let expected = values(&self.native, sql).await.unwrap();
            self.check_expected(sql, reductions, &expected).await;
        }

        async fn check_expected(
            &self,
            sql: &str,
            reductions: usize,
            expected: &[Vec<ScalarValue>],
        ) {
            self.rows.paths.lock().unwrap().clear();
            self.rows.reductions.lock().unwrap().clear();
            self.rows.scanned_rows.store(0, AtomicOrdering::Relaxed);
            let session = self.context.read_session();
            let initial_floor = session.min_sequence_number();
            let actual = values(self.context.datafusion(), sql).await.unwrap();
            assert_eq!(actual.as_slice(), expected, "{sql}");
            let requests = self.rows.reductions.lock().unwrap();
            // One request carries every range, so each sends the floor the session started
            // with.
            for request in requests.iter() {
                assert_eq!(request.min_sequence_number, initial_floor, "{sql}");
            }
            if !requests.is_empty() {
                assert_eq!(session.min_sequence_number(), Some(7));
            }
            // Each range is one reduction, and one aggregate sends all of its ranges in
            // one ReduceMany request.
            assert_eq!(requests.len(), reductions, "{sql}: {requests:?}");
            let paths = self.rows.paths.lock().unwrap();
            assert_eq!(paths.len(), usize::from(reductions > 0), "{sql}: {paths:?}");
            assert!(
                paths.iter().all(|p| p.ends_with("/ReduceMany")),
                "{sql}: {paths:?}"
            );
        }
    }

    async fn values(
        ctx: &DataFusionSessionContext,
        sql: &str,
    ) -> DataFusionResult<Vec<Vec<ScalarValue>>> {
        let batches = ctx.sql(sql).await?.collect().await?;
        batch_values(&batches)
    }

    fn batch_values(batches: &[RecordBatch]) -> DataFusionResult<Vec<Vec<ScalarValue>>> {
        batches
            .iter()
            .flat_map(|batch| {
                (0..batch.num_rows()).map(|row| {
                    (0..batch.num_columns())
                        .map(|col| ScalarValue::try_from_array(batch.column(col), row))
                        .collect()
                })
            })
            .collect()
    }

    #[tokio::test]
    async fn existing_reduce_capabilities_use_one_request() {
        let fixture = Fixture::new().await;
        for sql in [
            "SELECT SUM(amount), MIN(amount), MAX(amount), AVG(amount) FROM orders",
            "SELECT SUM(amount) FROM orders WHERE status = 'open'",
            "SELECT DISTINCT region FROM orders ORDER BY region",
            "SELECT region FROM orders GROUP BY region ORDER BY region",
            "SELECT SUM(q.v), AVG(q.v) FROM (SELECT amount AS v FROM orders) q",
        ] {
            fixture.check(sql, 1).await;
        }
    }

    #[tokio::test]
    async fn limited_distinct_preserves_aggregation_limits() {
        use datafusion::physical_plan::aggregates::AggregateExec;

        let fixture = Fixture::new().await;
        for ctx in [&fixture.native, fixture.context.datafusion()] {
            values(ctx, "SET datafusion.execution.target_partitions = 1")
                .await
                .unwrap();
        }
        for (sql, unordered_input) in [
            ("SELECT DISTINCT id FROM orders LIMIT 1", false),
            ("SELECT DISTINCT status FROM orders LIMIT 1", true),
            (
                "SELECT x FROM (SELECT DISTINCT status AS x, region FROM orders) d LIMIT 1",
                true,
            ),
        ] {
            let native_plan = fixture
                .native
                .sql(sql)
                .await
                .unwrap()
                .create_physical_plan()
                .await
                .unwrap();
            assert!(native_plan
                .exists(|node| Ok(node
                    .downcast_ref::<AggregateExec>()
                    .and_then(AggregateExec::limit_options)
                    .is_some_and(|options| options.limit() == 1)))
                .unwrap());
            let frame = fixture.context.sql(sql).await.unwrap();
            let logical = frame.clone().into_optimized_plan().unwrap();
            let physical = frame.create_physical_plan().await.unwrap();
            let expected = values(&fixture.native, sql).await.unwrap();
            fixture.rows.paths.lock().unwrap().clear();
            fixture.rows.reductions.lock().unwrap().clear();
            let actual = values(fixture.context.datafusion(), sql).await.unwrap();
            let paths = fixture.rows.paths.lock().unwrap().clone();
            assert_eq!(
                paths
                    .iter()
                    .filter(|path| path.ends_with("/ReduceMany"))
                    .count(),
                0,
                "{sql}: {paths:?}\n{}",
                datafusion::physical_plan::displayable(physical.as_ref()).indent(true),
            );
            assert_eq!(
                paths.iter().filter(|path| path.ends_with("/Range")).count(),
                1,
                "{sql}: {paths:?}",
            );
            assert_eq!(actual, expected, "{sql}");
            assert!(logical
            .exists(|node| Ok(
                matches!(node, LogicalPlan::Aggregate(aggregate) if aggregate.aggr_expr.is_empty())
            ))
            .unwrap());
            assert!(physical
                .exists(|node| Ok(node.downcast_ref::<AggregateExec>().is_some()))
                .unwrap());
            if unordered_input {
                assert!(physical
                    .exists(|node| Ok(node
                        .downcast_ref::<AggregateExec>()
                        .and_then(AggregateExec::limit_options)
                        .is_some_and(|options| options.limit() == 1)))
                    .unwrap());
            }
        }
        fixture
            .check("SELECT DISTINCT id FROM orders ORDER BY id", 1)
            .await;
        fixture
            .check("SELECT COUNT(*) FROM orders LIMIT 1", 1)
            .await;
    }

    #[test]
    fn pushdown_rule_rewrites_plans_deeper_than_its_thread_stack() {
        use datafusion::{logical_expr::LogicalPlanBuilder, optimizer::OptimizerContext};

        // A frame of the rule's own for every plan level would overflow the 2 MiB stack of a
        // test thread long before this depth.
        let mut plan = LogicalPlanBuilder::empty(true);
        for level in 0..512 {
            plan = plan.alias(format!("t{level}")).unwrap();
        }
        let plan = plan.build().unwrap();
        let rewritten = KvAggregatePushdownRule::new()
            .rewrite(plan, &OptimizerContext::new())
            .unwrap();
        assert!(!rewritten.transformed);
    }

    #[tokio::test]
    async fn limit_outside_the_aggregate_keeps_group_only_pushdown() {
        let fixture = Fixture::new().await;

        // Sorting requires all groups before the limit can select its result.
        for sql in [
            "SELECT region FROM orders GROUP BY region ORDER BY region LIMIT 10",
            "SELECT region FROM orders GROUP BY region ORDER BY region DESC LIMIT 1",
            "SELECT DISTINCT region FROM orders ORDER BY region LIMIT 1",
            "SELECT x FROM (SELECT DISTINCT region AS x, status FROM orders ORDER BY x, status \
             LIMIT 3) d LIMIT 1 OFFSET 1",
        ] {
            fixture.check(sql, 1).await;
        }
    }

    #[tokio::test]
    async fn limit_outside_a_subquery_keeps_its_group_only_pushdown() {
        use datafusion::{
            logical_expr::{col, scalar_subquery, LogicalPlanBuilder},
            optimizer::OptimizerContext,
        };

        let fixture = Fixture::new().await;
        let orders = fixture
            .context
            .table("orders")
            .await
            .unwrap()
            .into_unoptimized_plan();
        let statuses = LogicalPlanBuilder::from(orders.clone())
            .aggregate(vec![col("status")], Vec::<Expr>::new())
            .unwrap();
        let store_aggregates = |plan: LogicalPlan| {
            let rewritten = KvAggregatePushdownRule::new()
                .rewrite(plan, &OptimizerContext::new())
                .unwrap();
            let mut count = 0;
            rewritten
                .data
                .apply_with_subqueries(|node| {
                    if let LogicalPlan::Extension(extension) = node {
                        count += usize::from(extension.node.name() == "KvAggregate");
                    }
                    Ok(TreeNodeRecursion::Continue)
                })
                .unwrap();
            count
        };

        // A limit above a projection reaches a group-only aggregate beneath it, which then
        // stays in DataFusion.
        let limited = statuses
            .clone()
            .project(vec![col("status")])
            .unwrap()
            .limit(0, Some(1))
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(store_aggregates(limited), 0);

        // The same aggregate in a subquery of that projection is a query of its own that the
        // limit does not reach, so the Store computes it.
        let subquery = scalar_subquery(Arc::new(statuses.build().unwrap()));
        let limited = LogicalPlanBuilder::from(orders)
            .project(vec![subquery])
            .unwrap()
            .limit(0, Some(1))
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(store_aggregates(limited), 1);
    }

    #[tokio::test]
    async fn limit_on_an_unrelated_branch_keeps_group_only_pushdown() {
        let fixture = Fixture::new().await;
        let sql = "SELECT r.region FROM (SELECT DISTINCT region FROM orders) r \
               CROSS JOIN (SELECT id FROM orders LIMIT 1) l ORDER BY r.region";
        let expected = values(&fixture.native, sql).await.unwrap();
        fixture.rows.paths.lock().unwrap().clear();
        let actual = values(fixture.context.datafusion(), sql).await.unwrap();
        assert_eq!(actual, expected, "{sql}");
        let paths = fixture.rows.paths.lock().unwrap().clone();
        assert_eq!(
            paths.iter().filter(|p| p.ends_with("/ReduceMany")).count(),
            1,
            "{sql}: {paths:?}"
        );
        assert_eq!(
            paths.iter().filter(|p| p.ends_with("/Range")).count(),
            1,
            "{sql}: {paths:?}"
        );
    }

    #[tokio::test]
    async fn subquery_expression_aggregates_use_reduce() {
        let fixture = Fixture::new().await;

        // Decorrelation turns the first subquery into a join input. The others stay in
        // expressions, where DataFusion plans each as a query of its own.
        for (sql, scans) in [
            (
                "SELECT id FROM orders o WHERE amount = \
                 (SELECT MAX(amount) FROM orders i WHERE i.status = o.status) ORDER BY id",
                1,
            ),
            (
                "SELECT id FROM orders WHERE amount > (SELECT AVG(amount) FROM orders)",
                1,
            ),
            ("SELECT (SELECT COUNT(*) FROM orders)", 0),
        ] {
            let expected = values(&fixture.native, sql).await.unwrap();
            let physical = fixture
                .context
                .sql(sql)
                .await
                .unwrap()
                .create_physical_plan()
                .await
                .unwrap();
            fixture.rows.paths.lock().unwrap().clear();
            let actual = values(fixture.context.datafusion(), sql).await.unwrap();
            assert_eq!(actual, expected, "{sql}");
            let paths = fixture.rows.paths.lock().unwrap().clone();
            assert_eq!(
                paths.iter().filter(|p| p.ends_with("/ReduceMany")).count(),
                1,
                "{sql}: {paths:?}\n{}",
                datafusion::physical_plan::displayable(physical.as_ref()).indent(true),
            );
            assert_eq!(
                paths.iter().filter(|p| p.ends_with("/Range")).count(),
                scans,
                "{sql}: {paths:?}"
            );
            assert!(physical
                .exists(|node| Ok(node.downcast_ref::<KvAggregateExec>().is_some()))
                .unwrap());
        }
    }

    #[tokio::test]
    async fn interleaved_jobs_preserve_output_positions() {
        let fixture = Fixture::new().await;
        fixture.check("SELECT SUM(amount), COUNT(*) FILTER (WHERE status = 'open'), AVG(amount), MIN(amount), MAX(amount) FROM orders", 1).await;
        fixture.check("SELECT SUM(amount), SUM(CASE WHEN status = 'open' THEN amount + 1 END), AVG(amount), MIN(amount), MAX(amount) FROM orders", 2).await;
        fixture.check("SELECT region, SUM(amount), COUNT(*) FILTER (WHERE status = 'open'), AVG(amount), MIN(amount), MAX(amount) FROM orders GROUP BY region ORDER BY region", 1).await;
    }

    #[tokio::test]
    async fn filters_keep_empty_groups_and_share_one_request() {
        let fixture = Fixture::new().await;
        fixture.check("SELECT region, COUNT(*), COUNT(*) FILTER (WHERE status = 'open') FROM orders GROUP BY region ORDER BY region", 1).await;
        fixture.check("SELECT region, SUM(amount) FILTER (WHERE status = 'open'), COUNT(*) FILTER (WHERE status = 'open') FROM orders GROUP BY region ORDER BY region", 1).await;
        fixture.check("SELECT region, SUM(amount) FILTER (WHERE status = 'open'), COUNT(*) FILTER (WHERE status = 'closed'), AVG(amount) FILTER (WHERE id > 99) FROM orders GROUP BY region ORDER BY region", 1).await;
        {
            let requests = fixture.rows.reductions.lock().unwrap();
            assert!(requests[0].params.filter.as_option().is_none());
            assert!(requests[0]
                .params
                .reducers
                .iter()
                .all(|reducer| reducer.filter.as_option().is_some()));
        }
        assert_eq!(fixture.rows.scanned_rows.load(AtomicOrdering::Relaxed), 4);
        fixture.check("SELECT region, SUM(CASE WHEN id > 1 THEN amount END) FILTER (WHERE status = 'open'), COUNT(*) FILTER (WHERE status = 'closed') FROM orders GROUP BY region ORDER BY region", 1).await;
    }

    #[tokio::test]
    async fn guards_share_the_request_that_reads_the_unguarded_range() {
        let fixture = Fixture::new().await;

        // Each guarded aggregate joins the one reduction per range that its query needs
        // anyway, as a reducer with its own filter. Groups that no guard selects remain.
        for (sql, requests) in [
            (
                "SELECT region, SUM(CASE WHEN status = 'open' THEN amount END), \
                 COUNT(CASE WHEN status = 'closed' THEN 1 END) \
                 FROM orders GROUP BY region ORDER BY region",
                1,
            ),
            // Both guards share one condition. DataFusion computes it in a projection.
            (
                "SELECT region, SUM(CASE WHEN status = 'open' THEN amount END), \
                 COUNT(CASE WHEN status = 'open' THEN 1 END) \
                 FROM orders GROUP BY region ORDER BY region",
                1,
            ),
            (
                "SELECT region, SUM(CASE WHEN status = 'open' THEN amount END), \
                 COUNT(CASE WHEN status = 'open' THEN 1 END) \
                 FROM orders WHERE id IN (1, 2, 4) GROUP BY region ORDER BY region",
                3,
            ),
            (
                "SELECT region, SUM(CASE WHEN status = 'missing' THEN amount END), \
                 COUNT(CASE WHEN id = 99 THEN 1 END), \
                 MIN(CASE WHEN id = 4 THEN amount END), \
                 MAX(CASE WHEN status = 'open' THEN amount END) \
                 FROM orders GROUP BY region ORDER BY region",
                1,
            ),
            (
                "SELECT COUNT(*), SUM(amount) FILTER (WHERE amount > 15), \
                 SUM(amount) FILTER (WHERE status = 'open') FROM orders",
                1,
            ),
            (
                "SELECT COUNT(*), SUM(CASE WHEN id > 1 THEN amount END), \
                 COUNT(CASE WHEN id = 4 THEN 1 END), \
                 SUM(CASE WHEN status = 'open' THEN 1 END) FILTER (WHERE id < 4) FROM orders",
                1,
            ),
            (
                "SELECT region, COUNT(CASE WHEN status = 'open' THEN id END) \
                 FROM orders WHERE id IN (1, 2, 4) GROUP BY region ORDER BY region",
                3,
            ),
            // A scalar aggregate applies its FILTER before evaluating its argument, in
            // DataFusion and in the worker, so the division never sees the first row.
            (
                "SELECT COUNT(*), SUM(id / (id - 1)) FILTER (WHERE id > 1) FROM orders",
                1,
            ),
        ] {
            fixture.check(sql, requests).await;
            for request in fixture.rows.reductions.lock().unwrap().iter() {
                assert!(
                    request
                        .params
                        .reducers
                        .iter()
                        .any(|reducer| reducer.filter.as_option().is_some()),
                    "a guard that shares a request must be a reducer filter: {sql}"
                );
            }
        }

        // A CASE value other than a column, a literal, or a row count keeps its guard as the row
        // filter of its own job. As a reducer filter, the guard would come after the grouped
        // division, and the division would fail on the first row. With no unguarded aggregate, the
        // seed job still lists the groups.
        for (sql, requests) in [
            (
                "SELECT COUNT(*), SUM(CASE WHEN id > 1 THEN id / (id - 1) END) FROM orders",
                2,
            ),
            (
                "SELECT region, COUNT(*), SUM(CASE WHEN id > 1 THEN id / (id - 1) END) \
                 FROM orders GROUP BY region ORDER BY region",
                2,
            ),
            (
                "SELECT region, COUNT(*), AVG(CASE WHEN id > 1 THEN amount END) \
                 FROM orders GROUP BY region ORDER BY region",
                2,
            ),
            (
                "SELECT region, SUM(CASE WHEN id > 1 THEN id / (id - 1) END), \
                 MAX(CASE WHEN status = 'open' THEN amount + 1 END) \
                 FROM orders GROUP BY region ORDER BY region",
                3,
            ),
        ] {
            fixture.check(sql, requests).await;
        }

        // Nothing reads the whole table here, so each guard keeps the range it narrows.
        fixture
            .check(
                "SELECT SUM(amount) FILTER (WHERE id = 1), SUM(amount) FILTER (WHERE id = 4) \
                 FROM orders",
                2,
            )
            .await;
        assert_eq!(fixture.rows.scanned_rows.load(AtomicOrdering::Relaxed), 2);

        // An average shares its count and sum validity, so a group without a selected row
        // must stay null.
        fixture
            .install_float_ranges(&[
                (0, 0, Some(1), 1, Some(0.5)),
                (0, 1, Some(1), 0, Some(1.5)),
                (0, 2, Some(2), 0, Some(2.0)),
                (1, 0, None, 1, None),
            ])
            .await;
        fixture
            .check(
                "SELECT category, AVG(CASE WHEN flag = 1 THEN value END), \
                 MIN(CASE WHEN flag = 0 THEN value END) \
                 FROM float_ranges GROUP BY category ORDER BY category",
                1,
            )
            .await;
    }

    #[tokio::test]
    async fn guards_keep_ranges_that_no_other_job_reads() {
        // The seed job reads the index range of one category. A guard on id reads one base
        // row. It shares the seed's request only when the index also holds its argument.
        for (cover_flag, requests, scanned_rows) in [(false, 2, 3), (true, 1, 2)] {
            let fixture = Fixture::new().await;
            let mut cover = vec!["amount".to_string()];
            if cover_flag {
                cover.push("flag".to_string());
            }
            let ids = [0, 1, 2, 3];
            fixture
                .install_indexed_table(
                    "indexed",
                    vec![
                        TableColumnConfig::new("id", DataType::Int64, false),
                        TableColumnConfig::new("category", DataType::Int64, false),
                        TableColumnConfig::new("amount", DataType::Int64, false),
                        TableColumnConfig::new("flag", DataType::Int64, false),
                    ],
                    &["id"],
                    vec![IndexSpec::new("category_idx", vec!["category".to_string()])
                        .unwrap()
                        .with_cover_columns(cover)],
                    ids.iter()
                        .map(|&id| KvRow {
                            values: vec![
                                CellValue::Int64(id),
                                CellValue::Int64(id / 2),
                                CellValue::Int64(id * 10),
                                CellValue::Int64(id % 2),
                            ],
                        })
                        .collect(),
                    vec![
                        Arc::new(Int64Array::from_iter_values(ids)),
                        Arc::new(Int64Array::from_iter_values(ids.iter().map(|id| id / 2))),
                        Arc::new(Int64Array::from_iter_values(ids.iter().map(|id| id * 10))),
                        Arc::new(Int64Array::from_iter_values(ids.iter().map(|id| id % 2))),
                    ],
                )
                .await;
            fixture
                .check(
                    "SELECT category, SUM(CASE WHEN id = 3 THEN flag END) FROM indexed \
                     WHERE category = 1 GROUP BY category",
                    requests,
                )
                .await;
            assert_eq!(
                fixture.rows.scanned_rows.load(AtomicOrdering::Relaxed),
                scanned_rows,
                "cover_flag={cover_flag}"
            );
        }

        // The worker cannot read a text key column, so this FILTER cannot run as a reducer
        // filter. Its own job reads the one entity that the key ranges select.
        let fixture = Fixture::new().await;
        let rows = [("1234567", 1, 10), ("1234567", 2, 20), ("other", 1, 30)];
        fixture
            .install_indexed_table(
                "tight",
                vec![
                    TableColumnConfig::new("entity", DataType::Utf8, false),
                    TableColumnConfig::new("version", DataType::UInt64, false),
                    TableColumnConfig::new("v", DataType::Int64, false),
                ],
                &["entity", "version"],
                vec![],
                rows.iter()
                    .map(|&(entity, version, v)| KvRow {
                        values: vec![
                            CellValue::Utf8(entity.to_string()),
                            CellValue::UInt64(version),
                            CellValue::Int64(v),
                        ],
                    })
                    .collect(),
                vec![
                    Arc::new(StringArray::from_iter_values(rows.iter().map(|row| row.0))),
                    Arc::new(UInt64Array::from_iter_values(rows.iter().map(|row| row.1))),
                    Arc::new(Int64Array::from_iter_values(rows.iter().map(|row| row.2))),
                ],
            )
            .await;
        fixture
            .check(
                "SELECT COUNT(*), SUM(v) FILTER (WHERE entity = '1234567') FROM tight",
                2,
            )
            .await;
        assert_eq!(fixture.rows.scanned_rows.load(AtomicOrdering::Relaxed), 5);
    }

    #[tokio::test]
    async fn grouped_filter_keeps_computed_projections_in_reduce() {
        let fixture = Fixture::new().await;
        for sql in [
            "SELECT region, SUM(amount + 1) FILTER (WHERE status = 'open'), \
             MIN(amount + 1) FILTER (WHERE status = 'open') \
             FROM orders GROUP BY region ORDER BY region",
            "SELECT region, SUM(value) FILTER (WHERE status = 'open') FROM \
             (SELECT region, status, amount + 1 AS value FROM orders) q \
             GROUP BY region ORDER BY region",
        ] {
            fixture.check(sql, 1).await;
        }
    }

    #[tokio::test]
    async fn guards_follow_precomputed_conditions_that_cannot_raise() {
        use datafusion::arrow::array::BooleanArray;

        // West has no open order, and one status and one flag are unknown.
        let fixture = Fixture::new().await;
        type Row = (
            i64,
            Option<&'static str>,
            Option<&'static str>,
            Option<i64>,
            i64,
            Option<bool>,
        );
        let rows: Vec<Row> = vec![
            (1, Some("east"), Some("open"), Some(10), 2, Some(true)),
            (2, Some("east"), Some("closed"), Some(30), 0, Some(false)),
            (3, Some("west"), Some("closed"), None, 1, None),
            (4, Some("west"), None, Some(20), 4, Some(true)),
            (5, None, Some("open"), Some(40), 5, Some(false)),
            (6, Some("north"), Some("closed"), Some(50), 1, Some(false)),
        ];
        let text =
            |value: Option<&str>| value.map_or(CellValue::Null, |v| CellValue::Utf8(v.into()));
        fixture
            .install_indexed_table(
                "pivot",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("region", DataType::Utf8, true),
                    TableColumnConfig::new("status", DataType::Utf8, true),
                    TableColumnConfig::new("amount", DataType::Int64, true),
                    TableColumnConfig::new("qty", DataType::Int64, false),
                    TableColumnConfig::new("urgent", DataType::Boolean, true),
                ],
                &["id"],
                vec![],
                rows.iter()
                    .map(|&(id, region, status, amount, qty, urgent)| KvRow {
                        values: vec![
                            CellValue::Int64(id),
                            text(region),
                            text(status),
                            amount.map_or(CellValue::Null, CellValue::Int64),
                            CellValue::Int64(qty),
                            urgent.map_or(CellValue::Null, CellValue::Boolean),
                        ],
                    })
                    .collect(),
                vec![
                    Arc::new(Int64Array::from_iter_values(rows.iter().map(|row| row.0))),
                    Arc::new(StringArray::from_iter(rows.iter().map(|row| row.1))),
                    Arc::new(StringArray::from_iter(rows.iter().map(|row| row.2))),
                    Arc::new(Int64Array::from_iter(rows.iter().map(|row| row.3))),
                    Arc::new(Int64Array::from_iter_values(rows.iter().map(|row| row.4))),
                    Arc::new(BooleanArray::from_iter(rows.iter().map(|row| row.5))),
                ],
            )
            .await;

        // DataFusion computes a condition that two CASE expressions share once, in a
        // projection beneath the aggregate. None of these conditions can raise there.
        let pivot = |condition: &str| {
            let aggregates = format!(
                "SUM(CASE WHEN {condition} THEN amount END), COUNT(CASE WHEN {condition} THEN 1 END)"
            );
            [
                format!("SELECT region, {aggregates} FROM pivot GROUP BY region ORDER BY region"),
                format!("SELECT {aggregates} FROM pivot"),
            ]
        };
        for condition in [
            "status = 'open'",
            "amount >= 20",
            "status = 'closed' AND id > 2",
            "status = 'open' OR status = 'closed'",
            "id IN (1, 4, 5, 6)",
            "status IN ('open', 'closed', 'held', 'void')",
            "status IS NULL",
            "amount IS NOT NULL",
            "NOT urgent",
        ] {
            for sql in pivot(condition) {
                fixture.check_reduced(&sql).await;
            }
        }
        fixture
            .check_reduced(
                "SELECT region, SUM(CASE WHEN is_open THEN amount END), COUNT(*) FROM \
                 (SELECT region, amount, status = 'open' AS is_open FROM pivot) q \
                 GROUP BY region ORDER BY region",
            )
            .await;

        // A projection evaluates these expressions on every row before any guard, so the division
        // fails on the row whose quantity is zero and the cast on a status. Casts, function calls,
        // and arithmetic stay where DataFusion evaluates them. So does IS TRUE on a nullable
        // operand. DataFusion 55.2 fails to plan it when two aggregates share it, natively as
        // well as here (apache/datafusion#27404). Each case names the error both plans must
        // raise, if they must. The IS TRUE case names none, so it holds with and without the
        // upstream fix.
        let mut refused = Vec::new();
        for (condition, raises) in [
            ("amount / qty > 1", Some("Divide by zero")),
            ("CAST(status AS BIGINT) = 1", Some("Cannot cast")),
            ("CAST(amount AS DOUBLE) > 15.5", None),
            ("lower(status) = 'open'", None),
            ("urgent IS TRUE", None),
        ] {
            refused.extend(pivot(condition).map(|sql| (sql, raises)));
        }
        for sql in [
            "SELECT SUM(amount + 1) FILTER (WHERE status = 'open'), \
             MAX(amount + 1) FILTER (WHERE status = 'closed') FROM pivot",
            "SELECT region, SUM(CASE WHEN status = 'open' THEN v END), COUNT(*) FROM \
             (SELECT region, status, amount + 1 AS v FROM pivot) q \
             GROUP BY region ORDER BY region",
        ] {
            refused.push((sql.to_string(), None));
        }
        for (sql, raises) in refused {
            fixture.rows.paths.lock().unwrap().clear();
            let native = values(&fixture.native, &sql).await;
            let store = values(fixture.context.datafusion(), &sql).await;
            match (native, store) {
                (Ok(native), Ok(store)) => {
                    assert!(raises.is_none(), "{sql} must raise {raises:?}");
                    assert_eq!(store, native, "{sql}");
                }
                (Err(native), Err(store)) => {
                    for error in [native.to_string(), store.to_string()] {
                        assert!(error.contains(raises.unwrap_or_default()), "{sql}: {error}");
                    }
                }
                (native, store) => {
                    panic!("both plans must raise or neither: {sql}: {native:?} / {store:?}")
                }
            }
            let paths = fixture.rows.paths.lock().unwrap();
            assert!(
                !paths.iter().any(|path| path.ends_with("/ReduceMany")),
                "an expression that is not known to be safe must stay ahead of its guard: {sql}"
            );
        }
    }

    /// CASE arms become one reducer argument only when their values are the same expression.
    /// Float literals are the same only bit for bit, because dividing by zeros of opposite sign
    /// gives infinities of opposite sign.
    #[tokio::test]
    async fn case_arms_share_an_argument_only_when_their_values_are_identical() {
        // The key ranges enforce both guards on the fixed-width key, so no worker filter is
        // involved. The first query takes its arms from different rows and must match native
        // DataFusion without a reduction.
        let fixture = Fixture::new().await;
        let sql =
            "SELECT MIN(CASE WHEN id = 1 THEN amount / 0.0 WHEN id = 2 THEN amount / -0.0 END) \
                   FROM orders";
        let native = values(&fixture.native, sql).await.unwrap();
        assert_eq!(native, [[ScalarValue::Float64(Some(f64::NEG_INFINITY))]]);
        assert_eq!(
            values(fixture.context.datafusion(), sql).await.unwrap(),
            native,
            "{sql}"
        );
        assert!(
            fixture.rows.reductions.lock().unwrap().is_empty(),
            "arms with different values must not share one reducer argument: {sql}"
        );
        fixture
            .check(
                "SELECT MIN(CASE WHEN id = 1 THEN amount / -0.0 WHEN id = 2 THEN amount / -0.0 END) \
                 FROM orders",
                2,
            )
            .await;

        let zero = |value: f64| PushdownValueExpr::Literal(KvReducedValue::Float64(value));
        assert_ne!(zero(0.0), zero(-0.0));
        assert_eq!(zero(f64::NAN), zero(f64::NAN));
        assert_ne!(zero(f64::NAN), zero(-f64::NAN));
        assert_eq!(
            PushdownValueExpr::Div(Box::new(PushdownValueExpr::Column(3)), Box::new(zero(-0.0))),
            PushdownValueExpr::Div(Box::new(PushdownValueExpr::Column(3)), Box::new(zero(-0.0)))
        );

        // An integer literal equals only the same value, and an operation equals only one with
        // equal operands on both sides.
        let int = |value: i64| PushdownValueExpr::Literal(KvReducedValue::Int64(value));
        let plus_one = |col_idx: usize| {
            PushdownValueExpr::Add(
                Box::new(PushdownValueExpr::Column(col_idx)),
                Box::new(int(1)),
            )
        };
        assert_ne!(int(1), int(2));
        assert_ne!(plus_one(3), plus_one(0));
        assert_ne!(
            plus_one(3),
            PushdownValueExpr::Add(Box::new(PushdownValueExpr::Column(3)), Box::new(int(2)))
        );

        // Arms that differ in an integer literal or a left operand must not share an argument.
        for (sql, expected) in [
            (
                "SELECT SUM(CASE WHEN status = 'open' THEN 1 WHEN status = 'closed' THEN 2 END) \
                 FROM orders",
                6,
            ),
            (
                "SELECT SUM(CASE WHEN id = 1 THEN amount + 1 WHEN id = 2 THEN id + 1 END) \
                 FROM orders",
                14,
            ),
        ] {
            fixture.rows.reductions.lock().unwrap().clear();
            let native = values(&fixture.native, sql).await.unwrap();
            assert_eq!(native, [[ScalarValue::Int64(Some(expected))]], "{sql}");
            assert_eq!(
                values(fixture.context.datafusion(), sql).await.unwrap(),
                native,
                "{sql}"
            );
            assert!(
                fixture.rows.reductions.lock().unwrap().is_empty(),
                "arms with different values must not share one reducer argument: {sql}"
            );
        }
    }

    /// Jobs share a request only when the Store would receive the same group keys and row
    /// filter. Zeros of opposite sign are different literals and different bounds, and a NaN
    /// is the same literal wherever it is written.
    #[test]
    fn jobs_share_a_request_only_when_its_group_keys_and_filter_are_identical() {
        let job = |group: f64, bound: f64| AggregateReduceJob {
            request: RangeReduceParams {
                reducers: Vec::new(),
                group_by: vec![KvExpr::Literal(KvReducedValue::Float64(group))],
                filter: Some(KvPredicate {
                    checks: vec![KvPredicateCheck {
                        field: KvFieldRef::Value {
                            index: 1,
                            kind: KvFieldKind::Float64,
                            nullable: true,
                        },
                        constraint: KvPredicateConstraint::FloatRange {
                            min: Some((bound, true)),
                            max: None,
                        },
                    }],
                    contradiction: false,
                }),
            },
            ranges: Vec::new(),
        };
        assert!(job(1.0, 0.0).shares_request(&job(1.0, 0.0)));
        assert!(job(f64::NAN, 1.0).shares_request(&job(f64::NAN, 1.0)));
        assert!(!job(1.0, 0.0).shares_request(&job(1.0, -0.0)));
        assert!(!job(0.0, 1.0).shares_request(&job(-0.0, 1.0)));
        assert!(!job(1.0, 0.0).shares_request(&job(1.0, 2.0)));
    }

    #[test]
    fn expressions_that_cannot_raise_form_a_closed_list() {
        use datafusion::{
            functions::string::expr_fn::lower,
            logical_expr::{binary_expr, cast, not, try_cast, when},
            prelude::{col, lit},
        };

        let (a, b, one) = (|| col("a"), || col("b"), || lit(1_i64));
        let equal = || a().eq(one());

        // Columns, literals, comparisons, null tests, IN lists, and AND, OR, and NOT over them
        // cannot raise.
        for expr in [
            a(),
            one(),
            equal(),
            a().not_eq(one()),
            a().lt(b()),
            a().lt_eq(one()),
            a().gt(one()),
            a().gt_eq(one()),
            equal().and(b().is_null()),
            equal().or(b().is_not_null()),
            not(equal()),
            b().is_null(),
            b().is_not_null(),
            a().in_list(vec![one(), b()], false),
            a().in_list(vec![one()], true),
        ] {
            assert!(
                cannot_raise(&expr).unwrap(),
                "cannot_raise must accept {expr}"
            );
        }

        // Casts, arithmetic, functions, CASE, boolean tests, LIKE, BETWEEN, IS DISTINCT FROM, and
        // any accepted form with one of them inside are refused.
        for expr in [
            cast(a(), DataType::Float64),
            try_cast(a(), DataType::Float64),
            a() + one(),
            a() / b(),
            Expr::Negative(Box::new(a())),
            lower(a()),
            when(equal(), b()).end().unwrap(),
            a().is_true(),
            a().is_not_true(),
            a().is_false(),
            a().is_not_false(),
            a().is_unknown(),
            a().is_not_unknown(),
            a().like(lit("x")),
            a().between(one(), b()),
            binary_expr(a(), Operator::IsDistinctFrom, one()),
            equal().and((a() / b()).gt(one())),
            not(cast(a(), DataType::Boolean)),
            a().in_list(vec![b() + one()], false),
            (a() + one()).is_null(),
        ] {
            assert!(
                !cannot_raise(&expr).unwrap(),
                "cannot_raise must refuse {expr}"
            );
        }
    }

    #[tokio::test]
    async fn filter_columns_participate_in_covering_access_selection() {
        for cover_filter in [false, true] {
            let fixture = Fixture::new().await;
            let mut cover = vec!["amount".to_string()];
            if cover_filter {
                cover.push("flag".to_string());
            }
            fixture
                .install_indexed_table(
                    "filtered_index",
                    vec![
                        TableColumnConfig::new("id", DataType::Int64, false),
                        TableColumnConfig::new("category", DataType::Int64, false),
                        TableColumnConfig::new("amount", DataType::Int64, false),
                        TableColumnConfig::new("flag", DataType::Int64, false),
                    ],
                    &["id"],
                    vec![IndexSpec::new("category_idx", vec!["category".to_string()])
                        .unwrap()
                        .with_cover_columns(cover)],
                    (0..4)
                        .map(|id| KvRow {
                            values: vec![
                                CellValue::Int64(id),
                                CellValue::Int64(id / 2),
                                CellValue::Int64(id * 10),
                                CellValue::Int64(id % 2),
                            ],
                        })
                        .collect(),
                    vec![
                        Arc::new(Int64Array::from(vec![0, 1, 2, 3])),
                        Arc::new(Int64Array::from(vec![0, 0, 1, 1])),
                        Arc::new(Int64Array::from(vec![0, 10, 20, 30])),
                        Arc::new(Int64Array::from(vec![0, 1, 0, 1])),
                    ],
                )
                .await;
            fixture.check("SELECT category, SUM(amount) FILTER (WHERE flag = 1) FROM filtered_index WHERE category = 1 GROUP BY category", 1).await;
            assert_eq!(
                fixture.rows.scanned_rows.load(AtomicOrdering::Relaxed),
                if cover_filter { 2 } else { 4 }
            );
            fixture
                .check(
                    "SELECT SUM(amount) FILTER (WHERE category = 1) FROM filtered_index",
                    1,
                )
                .await;
            assert_eq!(fixture.rows.scanned_rows.load(AtomicOrdering::Relaxed), 2);
        }
    }

    #[tokio::test]
    async fn integer_arithmetic_wraps_in_both_ansi_modes() {
        let fixture = Fixture::new().await;
        let sql = "SELECT COUNT(*), SUM(amount + 9223372036854775807) FROM orders";
        fixture.check(sql, 1).await;
        for ctx in [&fixture.native, fixture.context.datafusion()] {
            values(ctx, "SET datafusion.execution.enable_ansi_mode = true")
                .await
                .unwrap();
        }
        fixture.check(sql, 1).await;
    }

    #[tokio::test]
    async fn integer_negation_wraps_in_reduce_and_float_negation_stays_native() {
        let fixture = Fixture::with_amounts([Some(i64::MIN), Some(30), None, Some(-20)]).await;
        for sql in [
            "SELECT SUM(-amount), MIN(-id), MIN(-amount), MAX(-amount), COUNT(-amount) FROM orders",
            "SELECT region, SUM(-amount), AVG(-(amount + id)) FROM orders \
             GROUP BY region ORDER BY region",
            "SELECT -id, MIN(-amount) FROM orders GROUP BY -id ORDER BY 1",
            "SELECT SUM(CASE WHEN status = 'open' THEN -amount END) FROM orders",
        ] {
            fixture.check(sql, 1).await;
        }

        // Native negation of a constant reports overflow, while a worker would wrap it.
        let sql = "SELECT SUM(amount + -(-9223372036854775808)) FROM orders";
        fixture.rows.reductions.lock().unwrap().clear();
        for context in [&fixture.native, fixture.context.datafusion()] {
            let error = values(context, sql).await.unwrap_err();
            assert!(error.to_string().contains("Overflow"), "{sql}: {error}");
        }
        assert!(fixture.rows.reductions.lock().unwrap().is_empty(), "{sql}");

        // Negating a positive zero yields a negative zero, and zero minus it does not.
        fixture
            .replace_value_column(
                DataType::Float64,
                vec![CellValue::Float64(0.0), CellValue::Null],
                Arc::new(Float64Array::from(vec![Some(0.0), None])),
            )
            .await;
        let sql = "SELECT MIN(-value), MAX(-value), SUM(-value) FROM numbers";
        let expected = values(&fixture.native, sql).await.unwrap();
        assert_eq!(
            expected[0][1],
            ScalarValue::Float64(Some(-0.0)),
            "native negation must flip the sign of zero"
        );
        assert_eq!(
            values(fixture.context.datafusion(), sql).await.unwrap(),
            expected
        );
        assert!(fixture.rows.reductions.lock().unwrap().is_empty(), "{sql}");
    }

    #[tokio::test]
    async fn avg_converts_each_integer_before_accumulation() {
        let fixture = Fixture::with_amounts([Some(i64::MAX), Some(i64::MAX), None, Some(3)]).await;
        fixture
            .check(
                "SELECT SUM(amount), AVG(amount), MIN(amount), MAX(amount) FROM orders",
                1,
            )
            .await;
    }

    #[tokio::test]
    async fn integer_division_preserves_quotients_and_nulls_in_reduce() {
        let fixture = Fixture::with_amounts([Some(257), Some(-30), None, Some(20)]).await;
        fixture
            .check("SELECT SUM(amount / 2), COUNT(*) FROM orders", 1)
            .await;
        fixture
            .check(
                "SELECT region, SUM(amount / id), AVG(amount / id), COUNT(*), \
                 SUM(amount / 2) FILTER (WHERE status = 'open') \
                 FROM orders GROUP BY region ORDER BY region",
                1,
            )
            .await;

        fixture
            .replace_value_column(
                DataType::UInt64,
                vec![
                    CellValue::UInt64(u64::MAX),
                    CellValue::UInt64(31),
                    CellValue::Null,
                    CellValue::UInt64(1),
                ],
                Arc::new(UInt64Array::from(vec![
                    Some(u64::MAX),
                    Some(31),
                    None,
                    Some(1),
                ])),
            )
            .await;
        fixture
            .check(
                "SELECT SUM(value / arrow_cast(2, 'UInt64')), SUM(value / value), \
                 AVG(value / arrow_cast(2, 'UInt64')) FROM numbers",
                1,
            )
            .await;
    }

    #[tokio::test]
    async fn integer_float_casts_use_explicit_wire_casts() {
        let signed = vec![
            Some(i64::MIN),
            Some((1_i64 << 53) - 1),
            Some((1_i64 << 53) + 1),
            Some(i64::MAX),
            None,
        ];
        let unsigned = vec![
            Some(0),
            Some((1_u64 << 53) - 1),
            Some((1_u64 << 53) + 1),
            Some(u64::MAX),
            None,
        ];
        for (data_type, cells, array) in [
            (
                DataType::Int64,
                signed
                    .iter()
                    .map(|v| v.map(CellValue::Int64).unwrap_or(CellValue::Null))
                    .collect(),
                Arc::new(Int64Array::from(signed)) as ArrayRef,
            ),
            (
                DataType::UInt64,
                unsigned
                    .iter()
                    .map(|v| v.map(CellValue::UInt64).unwrap_or(CellValue::Null))
                    .collect(),
                Arc::new(UInt64Array::from(unsigned)) as ArrayRef,
            ),
        ] {
            let fixture = Fixture::new().await;
            fixture.replace_value_column(data_type, cells, array).await;
            for cast in ["CAST", "TRY_CAST"] {
                let expr = format!("{cast}(value AS DOUBLE)");
                for (sql, requests, grouped) in [
                    (format!("SELECT SUM({expr}) FROM numbers"), 1, false),
                    (format!("SELECT {expr}, SUM({expr}), COUNT(*) FROM numbers GROUP BY {expr} ORDER BY 1"), 1, true),
                    (format!("SELECT MIN({expr}), MAX({expr}) FROM numbers WHERE id IN (0, 2, 4)"), 3, false),
                ] {
                    fixture.check(&sql, requests).await;
                    for request in fixture.rows.reductions.lock().unwrap().iter() {
                        let request = exoware_sdk::to_domain_reduce_params(&request.params).unwrap();
                        if grouped {
                            assert!(matches!(request.group_by[0], KvExpr::CastFloat64(_)), "{sql}: {request:?}");
                        }
                        assert!(matches!(request.reducers[0].expr, Some(KvExpr::CastFloat64(_))), "{sql}: {request:?}");
                    }
                }
            }
            fixture
                .check("SELECT SUM(value * 2.0) FROM numbers", 1)
                .await;
            let requests = fixture.rows.reductions.lock().unwrap();
            let request = exoware_sdk::to_domain_reduce_params(&requests[0].params).unwrap();
            assert!(
                matches!(request.reducers[0].expr, Some(KvExpr::Mul(_, _))),
                "{request:?}"
            );
        }
    }

    #[tokio::test]
    async fn floating_division_preserves_zero_divisors_and_nulls_in_reduce() {
        let fixture = Fixture::new().await;
        fixture
            .replace_value_column(
                DataType::Float64,
                vec![
                    CellValue::Float64(1.0),
                    CellValue::Float64(2.0),
                    CellValue::Null,
                    CellValue::Float64(4.0),
                ],
                Arc::new(Float64Array::from(vec![
                    Some(1.0),
                    Some(2.0),
                    None,
                    Some(4.0),
                ])),
            )
            .await;
        for sql in [
            "SELECT SUM(value / 0.0), AVG(value / 0.0), COUNT(value / 0.0) FROM numbers",
            "SELECT SUM(value / -0.0), AVG(value / -0.0) FROM numbers",
            "SELECT SUM(value / (value - 1.0)), AVG(value / value), COUNT(*) FROM numbers",
            "SELECT SUM(value / (value - 1.0)) FROM numbers WHERE id > 0",
            "SELECT COUNT((value - value) / (value - value)) FROM numbers",
        ] {
            fixture.check(sql, 1).await;
        }
    }

    #[tokio::test]
    async fn integer_division_errors_come_from_reduce() {
        let fixture = Fixture::with_amounts([None, Some(i64::MIN), Some(0), Some(20)]).await;
        for (sql, error_fragment) in [
            ("SELECT SUM(amount / 0) FROM orders", "Divide by zero"),
            (
                "SELECT SUM(CAST(amount / 0 AS DOUBLE)) FROM orders",
                "Divide by zero",
            ),
            (
                "SELECT SUM(TRY_CAST(amount / 0 AS DOUBLE)) FROM orders",
                "Divide by zero",
            ),
            ("SELECT SUM(id / amount) FROM orders", "Divide by zero"),
            ("SELECT SUM(amount / -1) FROM orders", "overflow"),
            (
                "SELECT region, COUNT(*), SUM(id / (id - 1)) FILTER (WHERE id > 1) \
                 FROM orders GROUP BY region",
                "Divide by zero",
            ),
            (
                "SELECT SUM(amount + id / (id - 1)) FROM orders",
                "Divide by zero",
            ),
        ] {
            let native_error = values(&fixture.native, sql).await.unwrap_err();
            assert!(
                native_error
                    .to_string()
                    .to_lowercase()
                    .contains(&error_fragment.to_lowercase()),
                "{sql}: {native_error}"
            );
            fixture.rows.paths.lock().unwrap().clear();
            fixture.rows.reductions.lock().unwrap().clear();
            let store_error = values(fixture.context.datafusion(), sql).await.unwrap_err();
            assert!(
                store_error
                    .to_string()
                    .to_lowercase()
                    .contains(&error_fragment.to_lowercase()),
                "{sql}: {store_error}"
            );
            let paths = fixture.rows.paths.lock().unwrap();
            assert_eq!(paths.len(), 1, "{sql}: {paths:?}");
            assert!(paths[0].ends_with("/ReduceMany"), "{sql}: {paths:?}");
        }
    }

    #[tokio::test]
    async fn integer_division_preserves_filter_and_case_evaluation_order() {
        let fixture = Fixture::new().await;
        for sql in [
            "SELECT COUNT(*), SUM(id / (id - 1)) FILTER (WHERE id > 1) FROM orders",
            "SELECT COUNT(*), SUM(v / (v - 1)) FILTER (WHERE v > 1) FROM (SELECT id AS v FROM orders) q",
        ] {
            fixture.check(sql, 1).await;
        }
        fixture.rows.reductions.lock().unwrap().clear();
        for sql in [
            "SELECT SUM(id / (id - 1)) FILTER (WHERE id > 1), MIN(id / (id - 1)) FILTER (WHERE id > 1) FROM orders",
            "SELECT SUM(v) FILTER (WHERE id > 1) FROM (SELECT id, id / (id - 1) AS v FROM orders) q",
            "SELECT SUM(CASE WHEN id > 1 THEN v END) FROM (SELECT id, id / (id - 1) AS v FROM orders) q",
        ] {
            for context in [&fixture.native, fixture.context.datafusion()] {
                let error = values(context, sql).await.unwrap_err();
                assert!(
                    error.to_string().contains("Divide by zero"),
                    "{sql}: {error}"
                );
            }
            assert!(fixture.rows.reductions.lock().unwrap().is_empty(), "{sql}");
        }
        fixture
            .check(
                "SELECT COUNT(*), SUM(CASE WHEN id > 1 THEN id / (id - 1) END) FROM orders",
                2,
            )
            .await;
        fixture
            .check(
                "SELECT region, COUNT(*), SUM(CASE WHEN id > 1 THEN id / (id - 1) END) \
                 FROM orders GROUP BY region ORDER BY region",
                2,
            )
            .await;

        let fixture = Fixture::with_amounts([None; 4]).await;
        fixture
            .check("SELECT SUM(amount / 0), COUNT(amount / 0) FROM orders", 1)
            .await;
    }

    #[tokio::test]
    async fn lower_preserves_unicode_and_nulls_in_reduce() {
        let fixture = Fixture::new().await;
        let strings = vec![Some("İΣ"), Some("ΟΣ"), Some("Straße"), Some(""), None];
        fixture
            .replace_value_column(
                DataType::Utf8,
                strings
                    .iter()
                    .map(|value| {
                        value
                            .map(|value| CellValue::Utf8(value.to_owned()))
                            .unwrap_or(CellValue::Null)
                    })
                    .collect(),
                Arc::new(StringArray::from(strings)),
            )
            .await;
        fixture
            .check(
                "SELECT lower(value), COUNT(*), MIN(lower(value)), MAX(lower(value)) \
                 FROM numbers GROUP BY lower(value) ORDER BY lower(value)",
                1,
            )
            .await;
    }

    #[tokio::test]
    async fn date_trunc_preserves_day_boundaries_in_reduce() {
        use datafusion::arrow::array::TimestampMicrosecondArray;

        let fixture = Fixture::new().await;
        let day = 86_400_000_000;
        let timestamps = vec![
            Some(-day - 1),
            Some(-1),
            Some(0),
            Some(day - 1),
            Some(day),
            None,
        ];
        fixture
            .replace_value_column(
                DataType::Timestamp(TimeUnit::Microsecond, None),
                timestamps
                    .iter()
                    .map(|value| value.map(CellValue::Timestamp).unwrap_or(CellValue::Null))
                    .collect(),
                Arc::new(TimestampMicrosecondArray::from(timestamps)),
            )
            .await;
        fixture
            .check(
                "SELECT date_trunc('day', value), COUNT(*), MIN(date_trunc('day', value)), \
                 MAX(date_trunc('day', value)) FROM numbers \
                 GROUP BY date_trunc('day', value) ORDER BY date_trunc('day', value)",
                1,
            )
            .await;
    }

    #[tokio::test]
    async fn date_trunc_date_casts_preserve_units_and_fallback() {
        use datafusion::arrow::array::{Date32Array, Date64Array};

        for (data_type, rows, array) in [
            (
                DataType::Date32,
                vec![
                    CellValue::Date32(-1),
                    CellValue::Date32(0),
                    CellValue::Date32(1),
                    CellValue::Null,
                ],
                Arc::new(Date32Array::from(vec![Some(-1), Some(0), Some(1), None])) as ArrayRef,
            ),
            (
                DataType::Date64,
                vec![
                    CellValue::Date64(-86_400_000),
                    CellValue::Date64(0),
                    CellValue::Date64(86_400_000),
                    CellValue::Null,
                ],
                Arc::new(Date64Array::from(vec![
                    Some(-86_400_000),
                    Some(0),
                    Some(86_400_000),
                    None,
                ])) as ArrayRef,
            ),
        ] {
            let fixture = Fixture::new().await;
            fixture.replace_value_column(data_type, rows, array).await;
            for expr in [
                "date_trunc('day', value)",
                "date_trunc('day', arrow_cast(value, 'Timestamp(Microsecond, None)'))",
            ] {
                let sql =
                    format!("SELECT {expr}, COUNT(*) FROM numbers GROUP BY {expr} ORDER BY 1");
                let expected = values(&fixture.native, &sql).await.unwrap();
                let actual = values(fixture.context.datafusion(), &sql).await.unwrap();
                assert_eq!(actual, expected, "{sql}");
                assert!(fixture.rows.reductions.lock().unwrap().is_empty(), "{sql}");
            }
        }
    }

    #[tokio::test]
    async fn unsupported_casts_and_filters_preserve_results_and_errors() {
        let fixture = Fixture::with_amounts([Some(257), Some(30), None, Some(20)]).await;
        for sql in [
            "SELECT SUM(TRY_CAST(amount AS TINYINT)) FROM orders",
            "SELECT COUNT(*) FROM orders WHERE TRY_CAST(status AS BIGINT) IS NULL",
            "SELECT SUM(amount) FROM orders WHERE status = 'open' AND amount % 3 = 1",
            "SELECT COUNT(*) FILTER (WHERE amount / 2 > 10) FROM orders",
            "SELECT SUM(amount) FROM (SELECT amount FROM orders LIMIT 2) q",
        ] {
            let expected = values(&fixture.native, sql).await.unwrap();
            let actual = values(fixture.context.datafusion(), sql).await.unwrap();
            assert_eq!(actual, expected, "{sql}");
        }
        let sql = "SELECT SUM(CAST(amount AS TINYINT)) FROM orders";
        assert!(values(&fixture.native, sql).await.is_err());
        assert!(values(fixture.context.datafusion(), sql).await.is_err());
    }

    #[tokio::test]
    async fn empty_inputs_and_null_groups_preserve_aggregate_shapes() {
        let fixture = Fixture::with_amounts([None; 4]).await;
        fixture
        .check(
            "SELECT SUM(amount), AVG(amount), MIN(amount), MAX(amount), COUNT(amount) FROM orders",
            1,
        )
        .await;
        fixture
            .check(
                "SELECT SUM(amount), AVG(amount), COUNT(*) FROM orders WHERE status = 'missing'",
                1,
            )
            .await;
        fixture
            .check(
                "SELECT DISTINCT region FROM orders WHERE status = 'missing'",
                1,
            )
            .await;
    }

    #[tokio::test]
    async fn float_groups_and_worker_filters_preserve_total_ordering() {
        let fixture = Fixture::new().await;
        let values = vec![
            Some(-0.0),
            Some(0.0),
            Some(f64::NEG_INFINITY),
            Some(f64::INFINITY),
            Some(f64::NAN),
            Some(-f64::NAN),
            None,
        ];
        fixture
            .replace_value_column(
                DataType::Float64,
                values
                    .iter()
                    .map(|value| value.map(CellValue::Float64).unwrap_or(CellValue::Null))
                    .collect(),
                Arc::new(Float64Array::from(values)),
            )
            .await;
        for sql in [
            "SELECT value, COUNT(*) FROM numbers GROUP BY value ORDER BY value",
            "SELECT MIN(value), MAX(value) FROM numbers",
            "SELECT COUNT(*) FROM numbers WHERE value = 0.0",
            "SELECT COUNT(*) FROM numbers WHERE value > 0.0",
            "SELECT COUNT(*) FROM numbers WHERE value < 0.0",
            "SELECT COUNT(*) FROM numbers WHERE value >= 'NaN'::DOUBLE",
        ] {
            fixture.check(sql, 1).await;
        }
    }

    // Every input batch is one Store range, in request order. Partial states
    // come from raw Arrow rows so the oracle is independent of the Store wire decoder.
    async fn reference_extrema_ranges(
        batches: Vec<RecordBatch>,
        partial_final: bool,
    ) -> Vec<Vec<ScalarValue>> {
        use datafusion::{
            datasource::memory::MemorySourceConfig,
            execution::context::SessionConfig,
            functions_aggregate::{
                count::count_udaf,
                min_max::{max_udaf, min_udaf},
            },
            physical_expr::{aggregate::AggregateExprBuilder, expressions::Column, PhysicalExpr},
            physical_plan::{
                aggregates::{AggregateExec, AggregateMode, PhysicalGroupBy},
                collect, ExecutionPlan,
            },
        };

        let schema = batches[0].schema();
        let groups = PhysicalGroupBy::new_single(vec![(
            Arc::new(Column::new("category", 2)) as Arc<dyn PhysicalExpr>,
            "category".to_string(),
        )]);
        let aggregates = [min_udaf(), max_udaf(), count_udaf()]
            .into_iter()
            .enumerate()
            .map(|(index, function)| {
                Arc::new(
                    AggregateExprBuilder::new(function, vec![Arc::new(Column::new("value", 4))])
                        .schema(schema.clone())
                        .alias(format!("result_{index}"))
                        .build()
                        .unwrap(),
                )
            })
            .collect::<Vec<_>>();
        let mut config = SessionConfig::new();
        config
            .options_mut()
            .execution
            .skip_partial_aggregation_probe_rows_threshold = usize::MAX;
        let context = DataFusionSessionContext::new_with_config(config).task_ctx();
        let (mode, source, groups) = if partial_final {
            let mut states = Vec::new();
            let mut state_schema = None;
            for batch in batches {
                let source =
                    MemorySourceConfig::try_new_exec(&[vec![batch]], schema.clone(), None).unwrap();
                let partial = AggregateExec::try_new(
                    AggregateMode::Partial,
                    groups.clone(),
                    aggregates.clone(),
                    vec![None; aggregates.len()],
                    source,
                    schema.clone(),
                )
                .unwrap();
                state_schema.get_or_insert_with(|| partial.schema());
                states.extend(collect(Arc::new(partial), context.clone()).await.unwrap());
            }
            (
                AggregateMode::Final,
                MemorySourceConfig::try_new_exec(&[states], state_schema.unwrap(), None).unwrap(),
                groups.as_final(),
            )
        } else {
            (
                AggregateMode::Single,
                MemorySourceConfig::try_new_exec(&[batches], schema.clone(), None).unwrap(),
                groups,
            )
        };
        let aggregate =
            AggregateExec::try_new(mode, groups, aggregates, vec![None; 3], source, schema)
                .unwrap();
        let batches = collect(Arc::new(aggregate), context).await.unwrap();
        let mut rows = batch_values(&batches).unwrap();
        rows.sort_by_key(|row| match &row[0] {
            ScalarValue::Int64(value) => *value,
            other => panic!("unexpected group key {other:?}"),
        });
        rows
    }

    #[tokio::test]
    async fn grouped_float_aggregates_use_reduce_across_ranges() {
        let fixture = Fixture::new().await;
        fixture
            .install_float_ranges(&[
                (1, 1, Some(1), 1, Some(2.0)),
                (1, 2, Some(1), 1, Some(4.0)),
                (1, 3, Some(2), 0, Some(50.0)),
                (1, 4, Some(3), 1, None),
                (1, 5, None, 1, Some(8.0)),
                (3, 1, Some(1), 1, Some(12.0)),
                (3, 2, Some(2), 0, Some(70.0)),
                (3, 3, Some(3), 1, None),
                (3, 4, None, 0, Some(16.0)),
                (5, 1, Some(1), 0, None),
                (5, 2, Some(4), 1, Some(24.0)),
                (9, 1, Some(99), 1, Some(999.0)),
            ])
            .await;

        let aggregates = [
            "COUNT(*)",
            "MIN(value)",
            "AVG(value)",
            "COUNT(value)",
            "MAX(value)",
            "SUM(value)",
        ];
        let filtered = |flag| {
            aggregates
                .iter()
                .map(|aggregate| format!("{aggregate} FILTER (WHERE flag = {flag})"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        for (name, select) in [
            ("fused", aggregates.join(", ")),
            ("filtered", filtered(1)),
            ("empty_filter", filtered(99)),
            ("interleaved", "MIN(value) FILTER (WHERE flag = 1), COUNT(*), AVG(value) FILTER (WHERE flag = 1), SUM(value), COUNT(value) FILTER (WHERE flag = 1), MAX(value)".to_string()),
        ] {
            let sql = format!("SELECT category, {select} FROM float_ranges WHERE bucket IN (1, 3, 5, 7) GROUP BY category ORDER BY category NULLS FIRST");
            let expected = values(&fixture.native, &sql).await.unwrap();
            assert_eq!(expected.len(), 5, "{name}");
            assert!(expected.iter().all(|row| row.len() == 7), "{name}");
            assert_eq!(expected[0][0], ScalarValue::Int64(None), "{name}");
            assert_eq!(expected[3][0], ScalarValue::Int64(Some(3)), "{name}");
            assert_eq!(expected[3][3], ScalarValue::Float64(None), "null-only AVG: {name}");
            if name == "empty_filter" {
                for row in &expected {
                    assert_eq!(row[1], ScalarValue::Int64(Some(0)));
                    assert_eq!(row[4], ScalarValue::Int64(Some(0)));
                    for index in [2, 3, 5, 6] {
                        assert_eq!(row[index], ScalarValue::Float64(None), "{name}");
                    }
                }
            } else {
                assert_eq!(expected[1][0], ScalarValue::Int64(Some(1)), "{name}");
                assert_eq!(expected[1][3], ScalarValue::Float64(Some(6.0)), "weighted AVG: {name}");
            }
            if name == "filtered" {
                assert_eq!(expected[2][0], ScalarValue::Int64(Some(2)));
                assert_eq!(expected[2][1], ScalarValue::Int64(Some(0)));
                assert_eq!(expected[2][3], ScalarValue::Float64(None), "filtered empty AVG");
            }
            fixture.check_expected(&sql, 4, &expected).await;
            fixture.assert_range_jobs(4, 1, 11);
            if name == "fused" {
                assert!(fixture.rows.reductions.lock().unwrap().iter()
                    .all(|request| request.params.reducers.len() == 7));
            }
        }

        for grouped in [false, true] {
            let (key, group_by) = if grouped {
                (
                    "category, ",
                    " GROUP BY category ORDER BY category NULLS FIRST",
                )
            } else {
                ("", "")
            };
            let sql = format!("SELECT {key}COUNT(*), COUNT(value), SUM(value), AVG(value), MIN(value), MAX(value) FROM float_ranges WHERE bucket IN (11, 13){group_by}");
            let expected = values(&fixture.native, &sql).await.unwrap();
            if grouped {
                assert!(expected.is_empty());
            } else {
                assert_eq!(
                    expected,
                    vec![vec![
                        ScalarValue::Int64(Some(0)),
                        ScalarValue::Int64(Some(0)),
                        ScalarValue::Float64(None),
                        ScalarValue::Float64(None),
                        ScalarValue::Float64(None),
                        ScalarValue::Float64(None),
                    ]]
                );
            }
            fixture.check_expected(&sql, 2, &expected).await;
            fixture.assert_range_jobs(2, 1, 0);
        }
    }

    #[tokio::test]
    async fn grouped_float_extrema_preserve_partial_final_range_order() {
        let nan_a = f64::from_bits(0x7ff8_0000_0000_0001);
        let nan_b = f64::from_bits(0x7ff8_0000_0000_0002);
        let negative_nan = f64::from_bits(0xfff8_0000_0000_0001);
        let cases = [
            ("positive_infinity", vec![Some(f64::INFINITY)], 1),
            ("negative_infinity", vec![Some(f64::NEG_INFINITY)], 1),
            ("negative_zero_first", vec![Some(-0.0), Some(0.0)], 1),
            ("positive_zero_first", vec![Some(0.0), Some(-0.0)], 1),
            ("positive_nan_first", vec![Some(nan_a), Some(1.0)], 1),
            ("positive_nan_last", vec![Some(1.0), Some(nan_a)], 1),
            ("negative_nan_first", vec![Some(negative_nan), Some(1.0)], 1),
            ("negative_nan_last", vec![Some(1.0), Some(negative_nan)], 1),
            ("payloads_forward", vec![Some(nan_a), Some(nan_b)], 1),
            ("payloads_reverse", vec![Some(nan_b), Some(nan_a)], 1),
            ("signs_forward", vec![Some(negative_nan), Some(nan_a)], 1),
            ("signs_reverse", vec![Some(nan_a), Some(negative_nan)], 1),
            (
                "non_associative_min",
                vec![Some(1.0), Some(nan_a), Some(2.0)],
                1,
            ),
            (
                "non_associative_max",
                vec![Some(2.0), Some(nan_b), Some(1.0)],
                1,
            ),
            ("null_only", vec![None, None], 1),
            ("late_group", vec![Some(3.0)], 0),
            ("null_then_finite", vec![None, Some(4.0)], 1),
            ("finite_then_null", vec![Some(4.0), None], 1),
        ];
        let mut rows = Vec::new();
        for (category, (_, values, split)) in cases.iter().enumerate() {
            for (index, value) in values.iter().enumerate() {
                rows.push((
                    if index < *split { 1 } else { 3 },
                    (category * 10 + index) as i64,
                    Some(category as i64),
                    1,
                    *value,
                ));
            }
        }
        rows.sort_by_key(|row| (row.0, row.1));
        let first_range_len = rows.iter().take_while(|row| row.0 == 1).count();
        let fixture = Fixture::new().await;
        let raw = fixture.install_float_ranges(&rows).await;
        let ranges = vec![
            raw.slice(0, 0),
            raw.slice(0, first_range_len),
            raw.slice(first_range_len, raw.num_rows() - first_range_len),
            raw.slice(0, 0),
        ];
        let single = reference_extrema_ranges(ranges.clone(), false).await;
        let partial_final = reference_extrema_ranges(ranges, true).await;
        assert_eq!(partial_final.len(), cases.len());
        for (case, column, single_value, final_value) in [
            ("non_associative_min", 1, 2.0, 1.0),
            ("non_associative_max", 2, 1.0, 2.0),
        ] {
            let index = cases.iter().position(|(name, _, _)| *name == case).unwrap();
            assert_eq!(
                single[index][column],
                ScalarValue::Float64(Some(single_value)),
                "{case}"
            );
            assert_eq!(
                partial_final[index][column],
                ScalarValue::Float64(Some(final_value)),
                "{case}"
            );
        }

        // Partial/Final defines the result for this range order. ScalarValue
        // equality checks NaN payload/sign bits and signed-zero representatives.
        fixture.check_expected(
            "SELECT category, MIN(value), MAX(value), COUNT(value) FROM float_ranges WHERE bucket IN (0, 1, 3, 7) GROUP BY category ORDER BY category NULLS FIRST",
            4,
            &partial_final,
        ).await;
        fixture.assert_range_jobs(4, 1, rows.len());

        for (index, (name, inputs, _)) in cases.iter().enumerate() {
            assert_eq!(
                partial_final[index][0],
                ScalarValue::Int64(Some(index as i64)),
                "{name}"
            );
            assert_eq!(
                partial_final[index][3],
                ScalarValue::Int64(Some(inputs.iter().flatten().count() as i64)),
                "{name}"
            );
        }
    }

    #[tokio::test]
    async fn grouped_float_extrema_preserve_nan_and_signed_zero_results() {
        for inputs in [
            vec![f64::INFINITY],
            vec![f64::NEG_INFINITY],
            vec![1.0, f64::NAN],
            vec![f64::NAN, 1.0],
            vec![-0.0, 0.0],
        ] {
            let fixture = Fixture::new().await;
            let len = inputs.len();
            fixture
                .install_indexed_table(
                    "extrema",
                    vec![
                        TableColumnConfig::new("id", DataType::Int64, false),
                        TableColumnConfig::new("category", DataType::Int64, false),
                        TableColumnConfig::new("flag", DataType::Int64, false),
                        TableColumnConfig::new("value", DataType::Float64, false),
                    ],
                    &["id"],
                    vec![],
                    inputs
                        .iter()
                        .enumerate()
                        .map(|(id, value)| KvRow {
                            values: vec![
                                CellValue::Int64(id as i64),
                                CellValue::Int64(7),
                                CellValue::Int64(1),
                                CellValue::Float64(*value),
                            ],
                        })
                        .collect(),
                    vec![
                        Arc::new(Int64Array::from_iter_values(0..len as i64)),
                        Arc::new(Int64Array::from(vec![7; len])),
                        Arc::new(Int64Array::from(vec![1; len])),
                        Arc::new(Float64Array::from(inputs)),
                    ],
                )
                .await;
            for function in ["MIN", "MAX"] {
                let sql = format!(
                "SELECT category, {function}(value) FROM extrema WHERE flag = 1 GROUP BY category"
            );
                fixture.check(&sql, 1).await;
            }
            fixture
                .check(
                    "SELECT MIN(value), MAX(value) FROM extrema WHERE flag = 1",
                    1,
                )
                .await;
        }
    }

    #[tokio::test]
    async fn fixed_size_binary_value_widths_preserve_aggregate_results() {
        let mut failures = Vec::new();
        for width in [0, 255, 256, 300] {
            let fixture = Fixture::new().await;
            let mut array = FixedSizeBinaryBuilder::new(width);
            let mut cells = Vec::new();
            for byte in [Some(1), Some(1), Some(2), None] {
                if let Some(byte) = byte {
                    let value = vec![byte; width as usize];
                    array.append_value(&value).unwrap();
                    cells.push(CellValue::FixedSizeBinary(value));
                } else {
                    array.append_null();
                    cells.push(CellValue::Null);
                }
            }
            fixture
                .replace_value_column(
                    DataType::FixedSizeBinary(width),
                    cells,
                    Arc::new(array.finish()),
                )
                .await;
            for sql in [
                "SELECT COUNT(value) FROM numbers",
                "SELECT value, COUNT(*) FROM numbers GROUP BY value ORDER BY value",
                "SELECT COUNT(*) FROM numbers WHERE value IS NOT NULL",
            ] {
                // DataFusion grouping cannot materialize zero-width binary output arrays
                if width == 0 && sql.contains("GROUP BY") {
                    continue;
                }
                let expected = values(&fixture.native, sql).await.unwrap();
                fixture.rows.paths.lock().unwrap().clear();
                match values(fixture.context.datafusion(), sql).await {
                    Ok(actual) => {
                        assert_eq!(actual, expected, "width {width}: {sql}");
                        let paths = fixture.rows.paths.lock().unwrap();
                        assert_eq!(
                            paths
                                .iter()
                                .filter(|path| path.ends_with("/ReduceMany"))
                                .count(),
                            usize::from(width <= 255),
                            "width {width}: {sql}: {paths:?}"
                        );
                        assert_eq!(
                            paths.iter().filter(|path| path.ends_with("/Range")).count(),
                            usize::from(width > 255),
                            "width {width}: {sql}: {paths:?}"
                        );
                    }
                    Err(error) => failures.push(format!("width {width}: {sql}: {error}")),
                }
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    #[tokio::test]
    async fn count_output_rejects_out_of_range_values() {
        let fixture = Fixture::new().await;
        let plan = fixture
            .context
            .sql("SELECT region, COUNT(*) FROM orders GROUP BY region")
            .await
            .unwrap()
            .create_physical_plan()
            .await
            .unwrap();
        let mut source = None;
        plan.apply(|node| {
            if let Some(exec) = node.downcast_ref::<KvAggregateExec>() {
                source = Some(exec.clone());
            }
            Ok(TreeNodeRecursion::Continue)
        })
        .unwrap();
        let source = source.unwrap();
        let job = &source.spec.aggregate_jobs[0];
        for value in [
            Some(KvReducedValue::UInt64(0)),
            Some(KvReducedValue::UInt64(i64::MAX as u64)),
            Some(KvReducedValue::UInt64(i64::MAX as u64 + 1)),
            Some(KvReducedValue::UInt64(u64::MAX)),
            None,
            Some(KvReducedValue::Int64(1)),
            Some(KvReducedValue::Float64(1.0)),
        ] {
            let response = RangeReduceResponse {
                results: Vec::new(),
                groups: [Some(KvReducedValue::UInt64(0)), value.clone()]
                    .into_iter()
                    .enumerate()
                    .map(|(index, value)| RangeReduceGroup {
                        group_values: vec![Some(KvReducedValue::Utf8(index.to_string()))],
                        results: vec![RangeReduceResult { value }],
                    })
                    .collect(),
            };
            let (results, groups) = exoware_sdk::to_proto_reduce_response(response);
            let result = connectrpc::StreamMessage::from_message(&query::ReduceManyResult {
                results,
                groups,
                ..Default::default()
            });
            let actual = source.decode_reduce_batch(job, std::slice::from_ref(result.view()));
            match value {
                Some(KvReducedValue::UInt64(count)) => {
                    let native = ScalarValue::UInt64(Some(count)).cast_to(&DataType::Int64);
                    if let Ok(expected) = native {
                        let batch = actual.unwrap();
                        assert_eq!(batch.num_rows(), 2);
                        assert_eq!(batch.column(1).null_count(), 0);
                        assert_eq!(
                            ScalarValue::try_from_array(batch.column(1), 1).unwrap(),
                            expected
                        );
                    } else {
                        assert!(
                            actual.is_err(),
                            "overflowing second count must fail the batch"
                        );
                    }
                }
                _ => assert!(actual.is_err(), "count must be a present UInt64"),
            }
        }
        for malformed in ["flags", "missing_key", "extra_key", "results", "value"] {
            let mut group: query::RangeReduceGroup = RangeReduceGroup {
                group_values: vec![Some(KvReducedValue::Utf8("east".to_string()))],
                results: vec![RangeReduceResult {
                    value: Some(KvReducedValue::UInt64(1)),
                }],
            }
            .into();
            match malformed {
                "flags" => group.group_values_present.clear(),
                "missing_key" => group.group_values.clear(),
                "extra_key" => group.group_values_present[0] = false,
                "results" => group.results.clear(),
                "value" => group.group_values[0] = Default::default(),
                _ => unreachable!(),
            }
            let result = connectrpc::StreamMessage::from_message(&query::ReduceManyResult {
                groups: vec![group],
                ..Default::default()
            });
            assert!(
                source
                    .decode_reduce_batch(job, std::slice::from_ref(result.view()))
                    .is_err(),
                "{malformed}"
            );
        }
        fixture.check("SELECT region, amount, status, COUNT(*) FROM orders GROUP BY region, amount, status ORDER BY region, amount, status", 1).await;
    }

    #[tokio::test]
    async fn unsigned_and_decimal_accumulation_preserves_overflow_and_empty_results() {
        let fixture = Fixture::new().await;
        fixture
            .replace_value_column(
                DataType::UInt64,
                vec![
                    CellValue::UInt64(u64::MAX),
                    CellValue::UInt64(2),
                    CellValue::Null,
                ],
                Arc::new(UInt64Array::from(vec![Some(u64::MAX), Some(2), None])),
            )
            .await;
        fixture
            .check(
                "SELECT SUM(value), MIN(value), MAX(value), AVG(value) FROM numbers",
                1,
            )
            .await;
        fixture
            .check(
                "SELECT SUM(value + CAST(1 AS BIGINT UNSIGNED)) FROM numbers",
                1,
            )
            .await;
        let fixture = Fixture::new().await;
        fixture
            .replace_value_column(
                DataType::Decimal128(10, 2),
                vec![
                    CellValue::Decimal128(1234),
                    CellValue::Decimal128(-501),
                    CellValue::Null,
                ],
                Arc::new(
                    Decimal128Array::from(vec![Some(1234), Some(-501), None])
                        .with_precision_and_scale(10, 2)
                        .unwrap(),
                ),
            )
            .await;
        fixture
            .check(
                "SELECT SUM(value), MIN(value), MAX(value), COUNT(value) FROM numbers",
                1,
            )
            .await;
        fixture
            .check(
                "SELECT SUM(value), MIN(value), MAX(value) FROM numbers WHERE id > 5",
                1,
            )
            .await;
        for sql in [
            "SELECT AVG(value) FROM numbers",
            "SELECT SUM(CAST(value AS DECIMAL(10, 1))) FROM numbers",
        ] {
            assert_eq!(
                values(fixture.context.datafusion(), sql).await.unwrap(),
                values(&fixture.native, sql).await.unwrap(),
                "{sql}"
            );
        }
    }

    #[tokio::test]
    async fn sum_case_one_preserves_null_when_no_rows_contribute() {
        let fixture = Fixture::new().await;
        fixture.check("SELECT SUM(CASE WHEN status = 'missing' THEN 1 END), COUNT(CASE WHEN status = 'missing' THEN 1 END) FROM orders", 1).await;
        fixture.check("SELECT region, SUM(CASE WHEN status = 'open' THEN 1 END), COUNT(*) FROM orders GROUP BY region ORDER BY region", 1).await;
    }

    #[tokio::test]
    async fn variable_text_keys_support_stored_fields_and_row_decoding() {
        let fixture = Fixture::new().await;
        let provider = fixture.context.table_provider("orders").await.unwrap();
        let store = provider.downcast_ref::<KvTable>().unwrap().store.clone();
        let schema = crate::KvSchema::new(store)
            .table(
                "texts",
                vec![
                    TableColumnConfig::new("id", DataType::Utf8, false),
                    TableColumnConfig::new("suffix", DataType::Int64, false),
                    TableColumnConfig::new("label", DataType::Utf8, false),
                    TableColumnConfig::new("measure", DataType::Int64, false),
                ],
                vec!["id".to_string(), "suffix".to_string()],
                vec![IndexSpec::new("label_idx", vec!["label".to_string()])
                    .unwrap()
                    .with_cover_columns(vec!["measure".to_string()])],
            )
            .unwrap();
        fixture.context.register_schema(schema).unwrap();
        let provider = fixture.context.table_provider("texts").await.unwrap();
        let table = provider.downcast_ref::<KvTable>().unwrap();
        let ids = [
            "short",
            "very-long-primary-key-over-sixteen-bytes",
            "a\0b",
            "a\u{1}b",
        ];
        let labels = [
            "x",
            "label-longer-than-sixteen-bytes",
            "label\0zero",
            "label\u{1}escape",
        ];
        {
            let mut stored = fixture.rows.values.lock().unwrap();
            stored.clear();
            for idx in 0..4 {
                let row = KvRow {
                    values: vec![
                        CellValue::Utf8(ids[idx].to_string()),
                        CellValue::Int64(idx as i64),
                        CellValue::Utf8(labels[idx].to_string()),
                        CellValue::Int64(10),
                    ],
                };
                stored.insert(
                    crate::codec::encode_primary_key_from_row(0, &row, &table.model).unwrap(),
                    crate::writer::encode_base_row_value(&row, &table.model).unwrap(),
                );
                let spec = &table.index_specs[0];
                stored.insert(
                    crate::codec::encode_secondary_index_key(0, spec, &table.model, &row).unwrap(),
                    crate::writer::encode_secondary_index_value(&row, &table.model, spec).unwrap(),
                );
            }
        }
        let batch = RecordBatch::try_new(
            table.model.schema.clone(),
            vec![
                Arc::new(StringArray::from(ids.to_vec())),
                Arc::new(Int64Array::from(vec![0, 1, 2, 3])),
                Arc::new(StringArray::from(labels.to_vec())),
                Arc::new(Int64Array::from(vec![10; 4])),
            ],
        )
        .unwrap();
        fixture
            .native
            .register_table(
                "texts",
                Arc::new(MemTable::try_new(batch.schema(), vec![vec![batch]]).unwrap()),
            )
            .unwrap();
        fixture.check("SELECT label, SUM(measure), COUNT(*) FROM texts WHERE label = 'label-longer-than-sixteen-bytes' GROUP BY label ORDER BY label", 1).await;
        for sql in [
            "SELECT id, SUM(suffix) FROM texts GROUP BY id ORDER BY id",
            "SELECT SUM(suffix) FROM texts",
        ] {
            assert_eq!(
                values(fixture.context.datafusion(), sql).await.unwrap(),
                values(&fixture.native, sql).await.unwrap(),
                "{sql}"
            );
        }
    }

    #[tokio::test]
    async fn fusion_and_seed_elimination_reduce_store_rows_with_one_session() {
        let fixture = Fixture::new().await;
        fixture
            .check(
                "SELECT SUM(amount), MIN(amount), MAX(amount), AVG(amount) FROM orders",
                1,
            )
            .await;
        assert_eq!(fixture.rows.scanned_rows.load(AtomicOrdering::Relaxed), 4);
        fixture.check("SELECT region, COUNT(*), COUNT(*) FILTER (WHERE status = 'open') FROM orders GROUP BY region ORDER BY region", 1).await;
        assert_eq!(fixture.rows.scanned_rows.load(AtomicOrdering::Relaxed), 4);
        fixture
            .check(
                "SELECT SUM(amount), MIN(amount), MAX(amount) FROM orders WHERE id IN (1, 4)",
                2,
            )
            .await;
        assert_eq!(fixture.rows.scanned_rows.load(AtomicOrdering::Relaxed), 2);
    }

    #[tokio::test]
    async fn explain_analyze_reports_partial_state_rows_and_reduce_requests() {
        let fixture = Fixture::new().await;
        for (sql, output_rows, store_ranges) in [
            (
                "SELECT region, SUM(amount) FROM orders GROUP BY region",
                3,
                1,
            ),
            // Each of the two ranges returns one state row for the single result row, and
            // one ReduceMany request carries both ranges.
            (
                "SELECT SUM(amount), MIN(amount) FROM orders WHERE id IN (1, 4)",
                2,
                2,
            ),
            (
                "SELECT region, COUNT(*) FROM orders WHERE status = 'missing' GROUP BY region",
                0,
                1,
            ),
        ] {
            let explained = values(
                fixture.context.datafusion(),
                &format!("EXPLAIN ANALYZE {sql}"),
            )
            .await
            .unwrap();
            let plan = explained[0][1].to_string();
            let node = plan
                .lines()
                .find(|line| line.contains("KvAggregateExec"))
                .unwrap_or_else(|| panic!("the aggregate must be pushed: {sql}\n{plan}"));
            for metric in [
                format!("output_rows={output_rows}"),
                "store_requests=1".to_string(),
                format!("store_ranges={store_ranges}"),
            ] {
                assert!(
                    node.contains(&metric),
                    "the node must report {metric}: {sql}\n{node}"
                );
            }

            // A recorded time is never zero, while the rendered value cannot tell an
            // unrecorded time from a short one.
            let plan = fixture
                .context
                .sql(sql)
                .await
                .unwrap()
                .create_physical_plan()
                .await
                .unwrap();
            datafusion::physical_plan::collect(
                plan.clone(),
                fixture.context.datafusion().task_ctx(),
            )
            .await
            .unwrap();
            let mut decode_nanos = None;
            plan.apply(|node| {
                if node.downcast_ref::<KvAggregateExec>().is_some() {
                    decode_nanos = node.metrics().and_then(|metrics| {
                        metrics.iter().find_map(|metric| match metric.value() {
                            MetricValue::ElapsedCompute(time) => Some(time.value()),
                            _ => None,
                        })
                    });
                }
                Ok(TreeNodeRecursion::Continue)
            })
            .unwrap();
            assert!(
                decode_nanos.is_some_and(|nanos| nanos > 0),
                "decoding responses must count as compute time: {sql}"
            );
        }
    }

    #[tokio::test]
    async fn tree_explain_renders_one_fact_per_line() {
        let fixture = Fixture::new().await;
        let ids = [0, 1, 2, 3];
        fixture
            .install_indexed_table(
                "indexed",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("category", DataType::Int64, false),
                    TableColumnConfig::new("amount", DataType::Int64, false),
                ],
                &["id"],
                vec![IndexSpec::new("category_idx", vec!["category".to_string()])
                    .unwrap()
                    .with_cover_columns(vec!["amount".to_string()])],
                ids.iter()
                    .map(|&id| KvRow {
                        values: vec![
                            CellValue::Int64(id),
                            CellValue::Int64(id / 2),
                            CellValue::Int64(id * 10),
                        ],
                    })
                    .collect(),
                vec![
                    Arc::new(Int64Array::from_iter_values(ids)),
                    Arc::new(Int64Array::from_iter_values(ids.iter().map(|id| id / 2))),
                    Arc::new(Int64Array::from_iter_values(ids.iter().map(|id| id * 10))),
                ],
            )
            .await;
        let word = |c: char| c.is_alphanumeric() || c == '_';
        let query_stats = vec![
            "query_stats:",
            "range_reduce(detail.extra:",
            "server-defined metadata)",
        ];

        // The lines inside the KvAggregateExec box, below its title and separator.
        let node_lines = |plan: &str| {
            let lines = plan
                .lines()
                .map(|line| line.trim_matches(|c: char| c == '│' || c.is_whitespace()))
                .collect::<Vec<_>>();
            let title = lines
                .iter()
                .position(|line| *line == "KvAggregateExec")
                .unwrap_or_else(|| panic!("the aggregate must be pushed:\n{plan}"));
            lines[title + 2..]
                .iter()
                .take_while(|line| !line.starts_with('└'))
                .map(|line| line.to_string())
                .collect::<Vec<_>>()
        };

        // A fact that fits the box is one `key: value` line. A longer one is its key on a
        // line followed by the wrapped value.
        for (sql, facts) in [
            (
                "SELECT category, SUM(amount) FROM indexed GROUP BY category",
                vec![
                    vec!["grouped: true"],
                    vec!["jobs: job0"],
                    vec!["mode: primary_key"],
                    vec!["predicate: <none>"],
                    vec!["exact: true"],
                    vec!["row_recheck: false"],
                    vec!["ranges: 1"],
                    vec!["full_scan_like: true"],
                    query_stats.clone(),
                ],
            ),
            (
                "SELECT DISTINCT category FROM indexed WHERE id >= 2",
                vec![
                    vec!["grouped: true"],
                    vec!["jobs: seed_job"],
                    vec!["mode: primary_key"],
                    vec!["predicate: id >= 2"],
                    vec!["exact: true"],
                    vec!["row_recheck: false"],
                    vec!["ranges: 1"],
                    vec!["full_scan_like: false"],
                    query_stats.clone(),
                ],
            ),
            // One job reads the index and the other the primary key, so only the first
            // has a constrained prefix. The ranges of both enforce their guards.
            (
                "SELECT SUM(amount) FILTER (WHERE category = 1), \
                 SUM(amount) FILTER (WHERE id = 2) FROM indexed",
                vec![
                    vec!["grouped: false"],
                    vec!["jobs: job0; job1"],
                    vec![
                        "mode:",
                        "secondary_index",
                        "(category_idx,",
                        "lexicographic);",
                        "primary_key",
                    ],
                    vec!["predicate:", "category = 1; id = 2"],
                    vec!["exact: true; true"],
                    vec!["row_recheck:", "false; false"],
                    vec!["ranges: 1; 1"],
                    vec!["full_scan_like:", "false; false"],
                    vec!["constrained_prefix:", "1; none"],
                    query_stats.clone(),
                ],
            ),
        ] {
            let explained = values(
                fixture.context.datafusion(),
                &format!("EXPLAIN FORMAT TREE {sql}"),
            )
            .await
            .unwrap();
            let plan = explained[0][1].to_string();
            let node = node_lines(&plan);
            assert_eq!(
                node.iter().filter(|line| !line.is_empty()).count(),
                facts.iter().map(Vec::len).sum::<usize>(),
                "the node must show these facts and no others: {sql}\n{plan}"
            );
            for fact in facts {
                assert!(
                    node.windows(fact.len()).any(|window| window == fact),
                    "the node must give {fact:?} lines of its own: {sql}\n{plan}"
                );
                for pair in fact.windows(2).skip(1) {
                    assert!(
                        !(pair[0].ends_with(word) && pair[1].starts_with(word)),
                        "a line must not break inside a word: {pair:?}"
                    );
                }
            }
        }

        // DataFusion's renderer cuts a node off after 30 lines, so twelve jobs lose their
        // last fields in the tree. The indented format still lists every job.
        let filters = (0..12)
            .map(|id| format!("SUM(amount) FILTER (WHERE id = {id})"))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!("SELECT {filters} FROM indexed");
        let tree = values(
            fixture.context.datafusion(),
            &format!("EXPLAIN FORMAT TREE {sql}"),
        )
        .await
        .unwrap();
        let node = node_lines(&tree[0][1].to_string());
        assert_eq!(
            node.last().map(String::as_str),
            Some("..."),
            "the renderer must mark where it cut the node: {node:?}"
        );
        assert!(
            !node.iter().any(|line| line == "query_stats:"),
            "twelve jobs must not fit the box: {node:?}"
        );
        let indented = values(fixture.context.datafusion(), &format!("EXPLAIN {sql}"))
            .await
            .unwrap()
            .iter()
            .map(|row| row[1].to_string())
            .collect::<String>();
        for job in 0..12 {
            assert!(
                indented.contains(&format!("job{job}{{")),
                "the indented plan must list job{job}:\n{indented}"
            );
        }
    }

    /// A line break inside a value stays inside that value, so a predicate literal can neither
    /// add nor replace a fact of the tree display.
    #[tokio::test]
    async fn tree_explain_keeps_a_multi_line_value_in_its_field() {
        let fixture = Fixture::new().await;

        // The two literals differ only where the first has a line break before `mode=`.
        let mut boxes = Vec::new();
        for literal in ["a\nmode=spoof", "a_nmode=spoof"] {
            let sql = format!(
                "EXPLAIN FORMAT TREE SELECT COUNT(*) FROM orders WHERE status = '{literal}'"
            );
            let explained = values(fixture.context.datafusion(), &sql).await.unwrap();
            let plan = explained[0][1].to_string();
            assert!(
                plan.contains("KvAggregateExec"),
                "the aggregate must be pushed:\n{plan}"
            );
            boxes.push(
                plan.lines()
                    .map(|line| {
                        line.trim_matches(|c: char| c == '│' || c.is_whitespace())
                            .to_string()
                    })
                    .collect::<Vec<_>>(),
            );
        }

        // Only the predicate value may differ, and it must show the break as an escape.
        let differing = boxes[0]
            .iter()
            .zip(&boxes[1])
            .filter(|(spoofed, plain)| spoofed != plain)
            .collect::<Vec<_>>();
        assert_eq!(
            (boxes[0].len(), differing),
            (
                boxes[1].len(),
                vec![(
                    &r"status = 'a\nmode=spoof'".to_string(),
                    &"status = 'a_nmode=spoof'".to_string()
                )]
            ),
            "the literal must stay one escaped predicate value, got {:#?}",
            boxes[0]
        );
    }

    fn final_reduce_plan(plan: Arc<dyn ExecutionPlan>) -> Arc<dyn ExecutionPlan> {
        let mut found = None;
        plan.apply(|node| {
            if let Some(aggregate) = node.downcast_ref::<AggregateExec>() {
                if matches!(
                    aggregate.mode(),
                    AggregateMode::Final | AggregateMode::FinalPartitioned
                ) && aggregate
                    .input()
                    .exists(|input| Ok(input.downcast_ref::<KvAggregateExec>().is_some()))?
                {
                    assert!(
                        found.is_none(),
                        "expected one Final aggregation over REDUCE"
                    );
                    found = Some(node.clone());
                }
            }
            Ok(TreeNodeRecursion::Continue)
        })
        .unwrap();
        found.expect("Final aggregation must consume the Store REDUCE source")
    }

    /// A session over `fixture` with a `limit`-byte query pool. `target_partitions` shapes
    /// DataFusion's plan. It does not limit how many ranges the Store reduces at once.
    fn aggregate_session_with_pool(
        fixture: &Fixture,
        limit: usize,
        target_partitions: usize,
    ) -> (
        crate::SqlContext,
        Arc<datafusion::execution::memory_pool::PeakRecordingPool>,
    ) {
        use datafusion::execution::{
            memory_pool::{FairSpillPool, PeakRecordingPool},
            runtime_env::RuntimeEnvBuilder,
        };

        let pool = Arc::new(PeakRecordingPool::new(Arc::new(FairSpillPool::new(limit))));
        let runtime = RuntimeEnvBuilder::new()
            .with_memory_pool(pool.clone())
            .build_arc()
            .unwrap();
        let config = fixture
            .context
            .datafusion()
            .copied_config()
            .with_create_default_catalog_and_schema(false)
            .with_batch_size(128)
            .with_target_partitions(target_partitions);
        let context = crate::SqlContext::builder(fixture.store.clone())
            .with_read_session(fixture.context.read_session().as_ref().clone())
            .with_config(config)
            .with_runtime_env(runtime)
            .configure_datafusion(|builder| {
                builder
                    .with_catalog_list(fixture.context.datafusion().state().catalog_list().clone())
            })
            .build();
        (context, pool)
    }

    #[tokio::test]
    async fn sql_final_spills_repeated_reduce_groups_in_query_pool() {
        use datafusion::execution::memory_pool::MemoryPool;

        let fixture = Fixture::new().await;
        let group_count = 8192usize;
        let rows = (0..2)
            .flat_map(|pass| {
                (0..group_count).map(move |group| {
                    (
                        (pass * 32 + (group / 512) * 2 + 1) as i64,
                        group as i64,
                        (group != 0).then(|| format!("{group:05}-{}", "x".repeat(512))),
                        (group != 0).then_some(if pass == 0 { 2.0 } else { 4.0 }),
                    )
                })
            })
            .collect::<Vec<_>>();
        fixture
            .install_indexed_table(
                "spill_ranges",
                vec![
                    TableColumnConfig::new("bucket", DataType::Int64, false),
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("category", DataType::Utf8, true),
                    TableColumnConfig::new("value", DataType::Float64, true),
                ],
                &["bucket", "id"],
                vec![],
                rows.iter()
                    .map(|(bucket, id, category, value)| KvRow {
                        values: vec![
                            CellValue::Int64(*bucket),
                            CellValue::Int64(*id),
                            category
                                .clone()
                                .map(CellValue::Utf8)
                                .unwrap_or(CellValue::Null),
                            value.map(CellValue::Float64).unwrap_or(CellValue::Null),
                        ],
                    })
                    .collect(),
                vec![
                    Arc::new(Int64Array::from_iter_values(rows.iter().map(|row| row.0))),
                    Arc::new(Int64Array::from_iter_values(rows.iter().map(|row| row.1))),
                    Arc::new(StringArray::from_iter(
                        rows.iter().map(|row| row.2.as_deref()),
                    )),
                    Arc::new(Float64Array::from_iter(rows.iter().map(|row| row.3))),
                ],
            )
            .await;
        let buckets = (1..64)
            .step_by(2)
            .map(|bucket| bucket.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let sql = format!("SELECT category, COUNT(*), SUM(value), AVG(value), MIN(value), MAX(value) FROM spill_ranges WHERE bucket IN ({buckets}) GROUP BY category");
        let expected = values(
            &fixture.native,
            &format!("{sql} ORDER BY category NULLS FIRST"),
        )
        .await
        .unwrap();
        let (context, pool) = aggregate_session_with_pool(&fixture, 2 * 1024 * 1024, 2);
        let plan = context
            .sql(&sql)
            .await
            .unwrap()
            .create_physical_plan()
            .await
            .unwrap();
        let final_plan = final_reduce_plan(plan.clone());
        let mut output = plan.execute(0, context.datafusion().task_ctx()).unwrap();
        let mut actual = Vec::new();
        while let Some(batch) = output.next().await {
            let batch = batch.unwrap();
            assert!(batch.num_rows() <= 128);
            actual.extend(batch_values(&[batch]).unwrap());
        }
        drop(output);
        assert!(final_plan.metrics().unwrap().spill_count().unwrap_or(0) > 0);
        assert!(
            pool.peak_reserved() > 0,
            "the SQL query pool must own Final state"
        );
        assert_eq!(pool.reserved(), 0);
        actual.sort_by(|left, right| left[0].partial_cmp(&right[0]).unwrap());
        assert_eq!(actual.len(), group_count);
        assert_eq!(expected.len(), group_count);
        for (actual, expected) in actual.iter().zip(&expected) {
            assert_eq!(actual, expected);
        }
        fixture.assert_range_jobs(32, 1, rows.len());
        let paths = fixture.rows.paths.lock().unwrap();
        assert_eq!(
            paths.len(),
            1,
            "one request carries all 32 ranges: {paths:?}"
        );
        assert!(
            paths.iter().all(|path| path.ends_with("/ReduceMany")),
            "{paths:?}"
        );
    }

    type ReduceBody = Result<Bytes, std::convert::Infallible>;

    /// Store transport that records each ReduceMany request and streams its response body
    /// from a sender the test holds. The body stays open until the test drops that sender, so
    /// the test controls when results arrive and when the response ends.
    #[derive(Clone)]
    struct ControlledReduceTransport {
        bodies: Arc<
            Mutex<
                std::collections::VecDeque<futures::channel::mpsc::UnboundedReceiver<ReduceBody>>,
            >,
        >,
        requests: Arc<Mutex<Vec<exoware_sdk::query::ReduceManyRequest>>>,
    }

    impl connectrpc::client::ClientTransport for ControlledReduceTransport {
        type ResponseBody = axum::body::Body;
        type Error = connectrpc::ConnectError;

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
                let bytes =
                    axum::body::to_bytes(axum::body::Body::new(request.into_body()), usize::MAX)
                        .await
                        .unwrap();
                let envelope =
                    connectrpc::envelope::Envelope::decode(&mut bytes::BytesMut::from(&bytes[..]))
                        .unwrap()
                        .unwrap();
                let request =
                    exoware_sdk::query::ReduceManyRequest::decode_from_slice(&envelope.data)
                        .unwrap();
                let receiver = transport
                    .bodies
                    .lock()
                    .unwrap()
                    .pop_front()
                    .expect("unexpected request or retry");
                transport.requests.lock().unwrap().push(request);
                Ok(axum::http::Response::builder()
                    .header("content-type", "application/connect+proto")
                    .body(axum::body::Body::from_stream(receiver))
                    .unwrap())
            })
        }
    }

    /// Registers `pending_ranges`, keyed by `(bucket, id)`, on a Store whose one ReduceMany
    /// response the test controls. Returns the transport, the range start of each bucket and
    /// the response body sender.
    async fn pending_ranges(
        fixture: &Fixture,
        buckets: &[i64],
    ) -> (
        ControlledReduceTransport,
        Vec<Vec<u8>>,
        futures::channel::mpsc::UnboundedSender<ReduceBody>,
    ) {
        let (sender, receiver) = futures::channel::mpsc::unbounded();
        let transport = ControlledReduceTransport {
            bodies: Arc::new(Mutex::new([receiver].into())),
            requests: Arc::new(Mutex::new(Vec::new())),
        };
        let client = StoreClient::builder()
            .url("http://query.test")
            .retry_config(exoware_sdk::RetryConfig::disabled())
            .client_transport(transport.clone())
            .build()
            .unwrap();
        let schema = crate::KvSchema::new(client.unprefixed())
            .table(
                "pending_ranges",
                vec![
                    TableColumnConfig::new("bucket", DataType::Int64, false),
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("category", DataType::Int64, false),
                ],
                vec!["bucket".to_string(), "id".to_string()],
                vec![],
            )
            .unwrap();
        fixture.context.register_schema(schema).unwrap();
        let provider = fixture
            .context
            .table_provider("pending_ranges")
            .await
            .unwrap();
        let model = &provider.downcast_ref::<KvTable>().unwrap().model;
        let starts = buckets
            .iter()
            .map(|&bucket| {
                crate::codec::encode_primary_key_bound(
                    model.table_prefix,
                    &[&CellValue::Int64(bucket)],
                    model,
                    false,
                )
                .unwrap()
                .to_vec()
            })
            .collect();
        (transport, starts, sender)
    }

    /// Waits until `ready` holds while the query output stays pending.
    async fn while_pending(output: &mut SendableRecordBatchStream, ready: impl Fn() -> bool) {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                assert!(futures::poll!(output.next()).is_pending());
                if ready() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn grouped_ranges_stream_from_one_request_and_cancel_cleanly() {
        use datafusion::execution::memory_pool::MemoryPool;

        let fixture = Fixture::new().await;
        let buckets = [1, 3, 5, 7, 9];
        let (transport, starts, sender) = pending_ranges(&fixture, &buckets).await;

        // A ReduceMany frame with one counted group per key for `range`, at a Store sequence.
        let frame = |range: u32, keys: std::ops::Range<i64>, sequence_number| {
            let (_, groups) = exoware_sdk::to_proto_reduce_response(RangeReduceResponse {
                results: vec![],
                groups: keys
                    .map(|key| RangeReduceGroup {
                        group_values: vec![Some(KvReducedValue::Int64(key))],
                        results: vec![RangeReduceResult {
                            value: Some(KvReducedValue::UInt64(1)),
                        }],
                    })
                    .collect(),
            });
            let frame = exoware_sdk::query::ReduceManyFrame {
                results: vec![exoware_sdk::query::ReduceManyResult {
                    range,
                    groups,
                    ..Default::default()
                }],
                detail: Some(exoware_sdk::query::Detail {
                    sequence_number,
                    ..Default::default()
                })
                .into(),
                ..Default::default()
            };
            Ok(connectrpc::envelope::Envelope::data(frame.encode_to_bytes()).encode())
        };

        let sql = "SELECT category, COUNT(*) FROM pending_ranges WHERE bucket IN (1, 3, 5, 7, 9) GROUP BY category";
        let (context, pool) = aggregate_session_with_pool(&fixture, 4 * 1024 * 1024, 2);
        let session = context.read_session();
        let plan = context
            .sql(sql)
            .await
            .unwrap()
            .create_physical_plan()
            .await
            .unwrap();
        final_reduce_plan(plan.clone());
        let mut output = plan.execute(0, context.datafusion().task_ctx()).unwrap();

        // One request carries every range, in bucket order, before any response arrives.
        while_pending(&mut output, || {
            transport.requests.lock().unwrap().len() == 1
        })
        .await;
        {
            let requests = transport.requests.lock().unwrap();
            assert_eq!(requests[0].params.len(), 1);
            assert_eq!(requests[0].min_sequence_number, None);
            let ranges = &requests[0].ranges;
            assert_eq!(
                ranges
                    .iter()
                    .map(|range| &range.start[..])
                    .collect::<Vec<_>>(),
                starts.iter().map(|start| &start[..]).collect::<Vec<_>>()
            );
            assert!(ranges.iter().all(|range| range.params == 0));
        }

        // Results reach the session and the final aggregate before the response ends.
        sender.unbounded_send(frame(0, 0..1, 11)).unwrap();
        while_pending(&mut output, || session.evaluated_sequence() == Some(11)).await;
        sender.unbounded_send(frame(1, 1..2, 11)).unwrap();
        sender.unbounded_send(frame(2, 2..1026, 11)).unwrap();
        while_pending(&mut output, || pool.peak_reserved() > 0).await;

        // Dropping the output closes the body, frees the pool, and sends no other request.
        assert!(!sender.is_closed());
        drop(output);
        assert!(sender.is_closed(), "the response body must be dropped");
        assert_eq!(pool.reserved(), 0);
        assert_eq!(transport.requests.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn scalar_jobs_share_one_request_and_cancel_cleanly() {
        let fixture = Fixture::new().await;
        let (transport, starts, sender) = pending_ranges(&fixture, &[1, 3, 5]).await;

        // Each filter selects another bucket, so each aggregate is a job with its own range.
        let sql = "SELECT COUNT(*) FILTER (WHERE bucket = 1), \
                   COUNT(*) FILTER (WHERE bucket = 3), \
                   COUNT(*) FILTER (WHERE bucket = 5) FROM pending_ranges";
        let (context, _) = aggregate_session_with_pool(&fixture, 4 * 1024 * 1024, 2);
        let plan = context
            .sql(sql)
            .await
            .unwrap()
            .create_physical_plan()
            .await
            .unwrap();
        final_reduce_plan(plan.clone());
        let mut output = plan.execute(0, context.datafusion().task_ctx()).unwrap();

        // The three jobs send their params once each, and their ranges in job order, in one
        // request.
        while_pending(&mut output, || {
            transport.requests.lock().unwrap().len() == 1
        })
        .await;
        {
            let requests = transport.requests.lock().unwrap();
            assert_eq!(requests[0].params.len(), 3);
            assert_eq!(
                requests[0]
                    .ranges
                    .iter()
                    .map(|range| (&range.start[..], range.params))
                    .collect::<Vec<_>>(),
                [
                    (&starts[0][..], 0),
                    (&starts[1][..], 1),
                    (&starts[2][..], 2)
                ]
            );
        }

        // Dropping the output closes the one open body.
        assert!(!sender.is_closed());
        drop(output);
        assert!(sender.is_closed(), "the response body must be dropped");
        assert_eq!(transport.requests.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn sql_final_discards_state_after_a_later_reduce_range_fails() {
        use datafusion::execution::memory_pool::MemoryPool;

        let fixture = Fixture::new().await;
        // Bucket 1 has more groups than the 4096 a frame holds, so the Store sends its first
        // frame before bucket 3 fails. A frame still being built is dropped with the error.
        let groups = 4097;
        let mut rows = (0..groups)
            .map(|id| (1, id, Some(id), 1, Some(2.0)))
            .collect::<Vec<_>>();
        rows.extend([(3, 1, Some(7), 1, Some(4.0)), (5, 1, Some(7), 1, Some(8.0))]);
        fixture.install_float_ranges(&rows).await;
        *fixture
            .rows
            .values
            .lock()
            .unwrap()
            .values_mut()
            .nth(groups as usize)
            .unwrap() = Bytes::from_static(b"invalid row");
        let sql = "SELECT category, COUNT(*), SUM(value), AVG(value) FROM float_ranges WHERE bucket IN (1, 3, 5) GROUP BY category";
        let (context, pool) = aggregate_session_with_pool(&fixture, 16 * 1024 * 1024, 1);
        let plan = context
            .sql(sql)
            .await
            .unwrap()
            .create_physical_plan()
            .await
            .unwrap();
        final_reduce_plan(plan.clone());
        let mut output = plan.execute(0, context.datafusion().task_ctx()).unwrap();
        let error = output
            .next()
            .await
            .expect("query must report the later range failure")
            .expect_err("partial range state must not become a successful SQL result");
        let DataFusionError::External(error) = error.find_root() else {
            panic!("expected Store transport error, got {error}");
        };
        let error = error.downcast_ref::<exoware_sdk::ClientError>().unwrap();
        assert_eq!(
            error.rpc_code(),
            Some(connectrpc::ErrorCode::FailedPrecondition)
        );
        assert!(
            pool.peak_reserved() > 0,
            "the first range must have reached Final aggregation"
        );
        assert_eq!(pool.reserved(), 0, "query state must be released on error");
        assert!(output.next().await.is_none());
        drop(output);
        // One request carries all three ranges. On this test's single-thread runtime the Store
        // reduces them one after another, so the second fails before the third is read.
        fixture.assert_range_jobs(3, 1, groups as usize + 1);
        let paths = fixture.rows.paths.lock().unwrap();
        assert_eq!(paths.len(), 1, "{paths:?}");
        assert!(
            paths.iter().all(|path| path.ends_with("/ReduceMany")),
            "{paths:?}"
        );
    }

    #[tokio::test]
    async fn deterministic_reduce_errors_are_not_retried_by_the_sdk() {
        let fixture = Fixture::new().await;
        let provider = fixture.context.table_provider("orders").await.unwrap();
        let session = provider
            .downcast_ref::<KvTable>()
            .unwrap()
            .store
            .create_session();
        let start = Bytes::from_static(&[0]);
        let end = Bytes::from_static(&[1]);
        let invalid = RangeReduceParams {
            reducers: vec![RangeReducerSpec {
                op: RangeReduceOp::CountAll,
                expr: Some(KvExpr::Literal(KvReducedValue::Int64(1))),
                filter: None,
            }],
            group_by: vec![],
            filter: None,
        };
        let error = session
            .range_reduce(&start, &end, &invalid)
            .await
            .unwrap_err();
        assert_eq!(
            error.rpc_code(),
            Some(connectrpc::ErrorCode::InvalidArgument)
        );
        assert_eq!(fixture.rows.reductions.lock().unwrap().len(), 1);
        assert_eq!(fixture.rows.scanned_rows.load(AtomicOrdering::Relaxed), 0);
        fixture.rows.reductions.lock().unwrap().clear();
        *fixture
            .rows
            .values
            .lock()
            .unwrap()
            .first_entry()
            .unwrap()
            .get_mut() = Bytes::from_static(b"invalid row");
        let request = RangeReduceParams {
            reducers: vec![RangeReducerSpec {
                op: RangeReduceOp::SumField,
                expr: Some(KvExpr::Field(KvFieldRef::Value {
                    index: 3,
                    kind: KvFieldKind::Int64,
                    nullable: true,
                })),
                filter: None,
            }],
            group_by: vec![],
            filter: None,
        };
        let error = session
            .range_reduce(&start, &end, &request)
            .await
            .unwrap_err();
        assert_eq!(
            error.rpc_code(),
            Some(connectrpc::ErrorCode::FailedPrecondition)
        );
        assert_eq!(fixture.rows.reductions.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn overlapping_secondary_ranges_do_not_double_count_rows() {
        let fixture = Fixture::new().await;
        let provider = fixture.context.table_provider("orders").await.unwrap();
        let store = provider.downcast_ref::<KvTable>().unwrap().store.clone();
        let schema = crate::KvSchema::new(store)
            .table(
                "points",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("x", DataType::Int64, false),
                    TableColumnConfig::new("y", DataType::Int64, false),
                    TableColumnConfig::new("measure", DataType::Int64, false),
                ],
                vec!["id".to_string()],
                vec![IndexSpec::new("xy", vec!["x".to_string(), "y".to_string()])
                    .unwrap()
                    .with_cover_columns(vec!["measure".to_string()])],
            )
            .unwrap();
        fixture.context.register_schema(schema).unwrap();
        let provider = fixture.context.table_provider("points").await.unwrap();
        let table = provider.downcast_ref::<KvTable>().unwrap();
        {
            let mut stored = fixture.rows.values.lock().unwrap();
            stored.clear();
            for id in [1, 2] {
                let row = KvRow {
                    values: vec![
                        CellValue::Int64(id),
                        CellValue::Int64(2),
                        CellValue::Int64(id),
                        CellValue::Int64(id * 10),
                    ],
                };
                stored.insert(
                    crate::codec::encode_primary_key_from_row(0, &row, &table.model).unwrap(),
                    crate::writer::encode_base_row_value(&row, &table.model).unwrap(),
                );
                let spec = &table.index_specs[0];
                stored.insert(
                    crate::codec::encode_secondary_index_key(0, spec, &table.model, &row).unwrap(),
                    crate::writer::encode_secondary_index_value(&row, &table.model, spec).unwrap(),
                );
            }
        }
        let batch = RecordBatch::try_new(
            table.model.schema.clone(),
            vec![
                Arc::new(Int64Array::from(vec![1, 2])),
                Arc::new(Int64Array::from(vec![2, 2])),
                Arc::new(Int64Array::from(vec![1, 2])),
                Arc::new(Int64Array::from(vec![10, 20])),
            ],
        )
        .unwrap();
        fixture
            .native
            .register_table(
                "points",
                Arc::new(MemTable::try_new(batch.schema(), vec![vec![batch]]).unwrap()),
            )
            .unwrap();
        fixture
            .check(
                "SELECT COUNT(*), SUM(measure) FROM points WHERE x BETWEEN 1 AND 3 AND y IN (1, 2)",
                1,
            )
            .await;
        assert_eq!(fixture.rows.scanned_rows.load(AtomicOrdering::Relaxed), 2);
    }

    #[tokio::test]
    async fn timestamp_casts_preserve_values_and_reduce_identity_casts() {
        use datafusion::arrow::array::TimestampMicrosecondArray;

        for source_timezone in [None, Some(Arc::<str>::from("+02:00"))] {
            let fixture = Fixture::new().await;
            fixture
                .replace_value_column(
                    DataType::Timestamp(TimeUnit::Microsecond, source_timezone.clone()),
                    vec![CellValue::Timestamp(0), CellValue::Null],
                    Arc::new(
                        TimestampMicrosecondArray::from(vec![Some(0), None])
                            .with_timezone_opt(source_timezone.clone()),
                    ),
                )
                .await;
            for target_timezone in [None, Some("-05:00"), Some("UTC")] {
                let expr =
                    format!("arrow_cast(value, 'Timestamp(Microsecond, {target_timezone:?})')");
                let identity = source_timezone.is_some() || target_timezone.is_none();
                for sql in [
                    format!("SELECT MIN({expr}), MAX({expr}) FROM numbers"),
                    format!("SELECT {expr}, COUNT(*) FROM numbers GROUP BY {expr} ORDER BY 1"),
                ] {
                    if identity {
                        fixture.check(&sql, 1).await;
                    } else {
                        let expected = values(&fixture.native, &sql).await.unwrap();
                        fixture.rows.reductions.lock().unwrap().clear();
                        let actual = values(fixture.context.datafusion(), &sql).await.unwrap();
                        assert_eq!(actual, expected, "{sql}");
                        assert!(fixture.rows.reductions.lock().unwrap().is_empty(), "{sql}");
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn naive_timestamp_casts_preserve_errors_and_nulls() {
        use datafusion::{
            arrow::array::TimestampMicrosecondArray,
            functions_aggregate::expr_fn::min,
            logical_expr::{Cast, TryCast},
            prelude::col,
        };

        let fixture = Fixture::new().await;
        fixture
            .replace_value_column(
                DataType::Timestamp(TimeUnit::Microsecond, None),
                vec![CellValue::Timestamp(i64::MAX)],
                Arc::new(TimestampMicrosecondArray::from(vec![i64::MAX])),
            )
            .await;
        for try_cast in [true, false] {
            let target = DataType::Timestamp(TimeUnit::Microsecond, Some("UTC".into()));
            let expr = if try_cast {
                Expr::TryCast(TryCast::new(Box::new(col("value")), target.clone()))
            } else {
                Expr::Cast(Cast::new(Box::new(col("value")), target.clone()))
            };
            let mut results = Vec::new();
            fixture.rows.reductions.lock().unwrap().clear();
            for ctx in [&fixture.native, fixture.context.datafusion()] {
                results.push(
                    ctx.table("numbers")
                        .await
                        .unwrap()
                        .aggregate(vec![], vec![min(expr.clone())])
                        .unwrap()
                        .collect()
                        .await,
                );
            }
            for result in results {
                if try_cast {
                    let batches = result.unwrap();
                    assert_eq!(
                        ScalarValue::try_from_array(batches[0].column(0), 0).unwrap(),
                        ScalarValue::try_new_null(&target).unwrap()
                    );
                } else {
                    assert!(result.is_err());
                }
            }
            assert!(fixture.rows.reductions.lock().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn tagged_date_trunc_preserves_timestamp_overflow_errors() {
        use datafusion::arrow::array::TimestampMicrosecondArray;
        for timezone in [
            Some(Arc::<str>::from("UTC")),
            Some(Arc::<str>::from("+00:00")),
            None,
        ] {
            let fixture = Fixture::new().await;
            let timestamp = 10_000_000_000_000_000;
            fixture
                .replace_value_column(
                    DataType::Timestamp(TimeUnit::Microsecond, timezone.clone()),
                    vec![CellValue::Timestamp(timestamp)],
                    Arc::new(
                        TimestampMicrosecondArray::from(vec![timestamp])
                            .with_timezone_opt(timezone.clone()),
                    ),
                )
                .await;
            let sql = "SELECT date_trunc('day', value), COUNT(*) FROM numbers GROUP BY date_trunc('day', value)";
            if timezone.is_some() {
                let native_error = values(&fixture.native, sql).await.unwrap_err();
                assert!(
                    native_error.to_string().contains("out of range"),
                    "{native_error}"
                );
                let store_error = values(fixture.context.datafusion(), sql).await.unwrap_err();
                assert!(
                    store_error.to_string().contains("out of range"),
                    "{store_error}"
                );
                assert!(fixture.rows.reductions.lock().unwrap().is_empty());
            } else {
                fixture.check(sql, 1).await;
            }
        }
    }

    #[tokio::test]
    async fn secondary_float_boundaries_are_rechecked_before_reduction() {
        let fixture = Fixture::new().await;
        fixture
            .install_indexed_table(
                "scores",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("score", DataType::Float64, false),
                ],
                &["id"],
                vec![IndexSpec::new("score_idx", vec!["score".to_string()]).unwrap()],
                (0..4)
                    .map(|id| KvRow {
                        values: vec![CellValue::Int64(id), CellValue::Float64(id as f64)],
                    })
                    .collect(),
                vec![
                    Arc::new(Int64Array::from(vec![0, 1, 2, 3])),
                    Arc::new(Float64Array::from(vec![0.0, 1.0, 2.0, 3.0])),
                ],
            )
            .await;
        for sql in [
            "SELECT COUNT(*), SUM(id) FROM scores WHERE score > 1.0",
            "SELECT COUNT(*), SUM(id) FROM scores WHERE score < 2.0",
        ] {
            fixture.check(sql, 1).await;
            assert!(fixture.rows.reductions.lock().unwrap()[0]
                .params
                .filter
                .as_option()
                .is_some());
        }
    }

    #[tokio::test]
    async fn secondary_variable_key_prefix_does_not_skip_primary_suffix_filter() {
        let fixture = Fixture::new().await;
        let entries = [(0, 2), (1, 1), (1, 2), (2, 3)];
        fixture
            .install_indexed_table(
                "tenants",
                vec![
                    TableColumnConfig::new("tenant", DataType::Int64, false),
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("status", DataType::Utf8, false),
                ],
                &["tenant", "id"],
                vec![IndexSpec::new("status_idx", vec!["status".to_string()]).unwrap()],
                entries
                    .iter()
                    .map(|(tenant, id)| KvRow {
                        values: vec![
                            CellValue::Int64(*tenant),
                            CellValue::Int64(*id),
                            CellValue::Utf8("open".to_string()),
                        ],
                    })
                    .collect(),
                vec![
                    Arc::new(Int64Array::from(vec![0, 1, 1, 2])),
                    Arc::new(Int64Array::from(vec![2, 1, 2, 3])),
                    Arc::new(StringArray::from(vec!["open"; 4])),
                ],
            )
            .await;
        let sql = "SELECT COUNT(*) FROM tenants WHERE status = 'open' AND id = 2";
        assert_eq!(
            values(fixture.context.datafusion(), sql).await.unwrap(),
            values(&fixture.native, sql).await.unwrap()
        );
        assert!(fixture.rows.reductions.lock().unwrap().is_empty());
    }

    /// A row of the table `c`: `region`, `seq`, `v`, `w`, and `x`.
    type RegionRow = (&'static str, u64, Option<i64>, Option<i64>, Option<f64>);

    /// Installs the table `c` with primary key `(region, seq)`. A worker filter can read neither
    /// key column, because `region` has a variable width and `seq` follows it. The rows put
    /// regions that share a prefix with `eu` on both sides of it, and give the `eu` rows a null
    /// and a boundary value in every other column.
    async fn install_regions(fixture: &Fixture) {
        let nan = f64::NAN;
        let rows: Vec<RegionRow> = vec![
            ("", 1, Some(1), Some(-1), Some(2.0)),
            ("e", 1, Some(2), Some(-2), Some(2.0)),
            ("e", 2, Some(3), None, Some(nan)),
            ("eu", 0, Some(23), Some(7), Some(-0.0)),
            ("eu", 1, None, Some(9), Some(nan)),
            ("eu", 2, Some(25), None, None),
            ("eu", 3, Some(26), Some(8), Some(1.5)),
            ("eu", u64::MAX, Some(27), Some(-5), Some(0.0)),
            ("eu\0x", 1, Some(100), Some(100), Some(-1.0)),
            (
                "eu-central-longer-than-fifteen-bytes",
                1,
                Some(200),
                Some(200),
                Some(2.0),
            ),
            ("eu2", 1, Some(300), Some(300), None),
            ("us", 1, Some(400), Some(400), Some(f64::INFINITY)),
            ("us", 2, Some(500), Some(500), Some(-2.0)),
        ];
        fixture
            .install_indexed_table(
                "c",
                vec![
                    TableColumnConfig::new("region", DataType::Utf8, false),
                    TableColumnConfig::new("seq", DataType::UInt64, false),
                    TableColumnConfig::new("v", DataType::Int64, true),
                    TableColumnConfig::new("w", DataType::Int64, true),
                    TableColumnConfig::new("x", DataType::Float64, true),
                ],
                &["region", "seq"],
                vec![],
                rows.iter()
                    .map(|&(region, seq, v, w, x)| KvRow {
                        values: vec![
                            CellValue::Utf8(region.to_string()),
                            CellValue::UInt64(seq),
                            v.map_or(CellValue::Null, CellValue::Int64),
                            w.map_or(CellValue::Null, CellValue::Int64),
                            x.map_or(CellValue::Null, CellValue::Float64),
                        ],
                    })
                    .collect(),
                vec![
                    Arc::new(StringArray::from_iter_values(rows.iter().map(|row| row.0))),
                    Arc::new(UInt64Array::from_iter_values(rows.iter().map(|row| row.1))),
                    Arc::new(Int64Array::from_iter(rows.iter().map(|row| row.2))),
                    Arc::new(Int64Array::from_iter(rows.iter().map(|row| row.3))),
                    Arc::new(Float64Array::from_iter(rows.iter().map(|row| row.4))),
                ],
            )
            .await;
    }

    /// Returns a region one byte too long for any key and the longest region a key can hold
    /// only without `seq`. Neither has a range to read.
    fn unstorable_regions() -> [String; 2] {
        [
            "x".repeat(exoware_sdk::keys::MAX_KEY_LEN - 1),
            "x".repeat(exoware_sdk::keys::MAX_KEY_LEN),
        ]
    }

    #[tokio::test]
    async fn key_ranges_that_enforce_the_predicate_need_no_worker_filter() {
        let fixture = Fixture::new().await;
        install_regions(&fixture).await;

        // Each case lists its reductions and the rows its ranges hold. The last two
        // regions are too long for any key, so they have no range to read.
        let unstorable_regions = unstorable_regions();
        for (predicate, requests, scanned_rows) in [
            ("region = 'eu'", 1, 5),
            ("region = 'eu' AND seq <= 2", 1, 3),
            ("region = 'eu' AND seq = 18446744073709551615", 1, 1),
            ("region = ''", 1, 1),
            ("region = 'e'", 1, 2),
            ("region = 'eu\0x'", 1, 1),
            ("region = 'eu-central-longer-than-fifteen-bytes'", 1, 1),
            ("region IN ('eu', 'us')", 2, 7),
            ("region = 'missing'", 1, 0),
            (
                format!("region = '{}'", unstorable_regions[0]).as_str(),
                0,
                0,
            ),
            (
                format!("region = '{}'", unstorable_regions[1]).as_str(),
                0,
                0,
            ),
        ] {
            for projection in ["COUNT(*), SUM(v)", "MAX(w)"] {
                let sql = format!("SELECT {projection} FROM c WHERE {predicate}");
                fixture.check(&sql, requests).await;
                assert_eq!(
                    fixture.rows.scanned_rows.load(AtomicOrdering::Relaxed),
                    scanned_rows,
                    "the ranges must hold exactly the rows the predicate accepts: {sql}"
                );
                assert!(
                    fixture
                        .rows
                        .reductions
                        .lock()
                        .unwrap()
                        .iter()
                        .all(|request| request.params.filter.as_option().is_none()),
                    "ranges that enforce the predicate must replace the worker filter: {sql}"
                );
            }
        }
        fixture
            .check(
                "SELECT v, COUNT(*), MAX(w) FROM c WHERE region = 'eu' GROUP BY v ORDER BY v",
                1,
            )
            .await;
        let explain = values(
            fixture.context.datafusion(),
            "EXPLAIN SELECT COUNT(*), SUM(v) FROM c WHERE region = 'eu'",
        )
        .await
        .unwrap();
        assert!(
            explain.iter().any(|row| {
                let plan = row[1].to_string();
                plan.contains("KvAggregateExec") && plan.contains("exact=true, row_recheck=false")
            }),
            "the pushed aggregate must report that its ranges enforce the predicate: {explain:?}"
        );
    }

    /// Checks each case against native DataFusion. A case lists its predicate, its Reduce
    /// requests, the rows its ranges hold, and the checks in its worker filter.
    async fn check_worker_filters(
        fixture: &Fixture,
        table: &str,
        projections: &[&str],
        cases: &[(&str, usize, usize, Option<usize>)],
    ) {
        for &(predicate, requests, scanned_rows, checks) in cases {
            for projection in projections {
                let sql = format!("SELECT {projection} FROM {table} WHERE {predicate}");
                fixture.check(&sql, requests).await;
                assert_eq!(
                    fixture.rows.scanned_rows.load(AtomicOrdering::Relaxed),
                    scanned_rows,
                    "the ranges must hold the rows their constraints accept: {sql}"
                );
                for request in fixture.rows.reductions.lock().unwrap().iter() {
                    assert_eq!(
                        request
                            .params
                            .filter
                            .as_option()
                            .map(|filter| filter.checks.len()),
                        checks,
                        "the worker must check exactly the constraints the ranges leave open: {sql}"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn worker_filters_check_only_the_constraints_key_ranges_leave_open() {
        let fixture = Fixture::new().await;
        install_regions(&fixture).await;

        // The ranges enforce region, and seq where it follows one region, so the worker never
        // needs those key columns. It checks the constraints on v, w, and x alone.
        let unstorable = format!("region = '{}' AND v >= 0", unstorable_regions()[0]);
        check_worker_filters(
            &fixture,
            "c",
            &["COUNT(*), SUM(v)", "MAX(w), COUNT(x)"],
            &[
                ("region = 'eu' AND v >= 25", 1, 5, Some(1)),
                ("region = 'eu' AND v >= 25 AND w IS NOT NULL", 1, 5, Some(2)),
                ("region = 'eu' AND v IN (23, 26, 99)", 1, 5, Some(1)),
                ("region = 'eu' AND seq <= 2 AND v IS NULL", 1, 3, Some(1)),
                (
                    "region = 'eu' AND seq > 0 AND seq < 3 AND w > 0",
                    1,
                    2,
                    Some(1),
                ),
                ("region = 'eu' AND seq = 3 AND w = 8", 1, 1, Some(1)),
                (
                    "region = 'eu' AND seq IN (1, 3, 9) AND v >= 0",
                    3,
                    2,
                    Some(1),
                ),
                ("region IN ('eu', 'us') AND v < 400", 2, 7, Some(1)),
                ("region = 'eu' AND x >= 0.0", 1, 5, Some(1)),
                ("region = 'eu' AND x > 0.0", 1, 5, Some(1)),
                ("region = 'eu' AND x < 1.5 AND w IS NOT NULL", 1, 5, Some(2)),
                ("region = 'eu' AND x IS NULL", 1, 5, Some(1)),
                ("region = '' AND v = 1", 1, 1, Some(1)),
                ("region = 'eu\0x' AND w <= 100", 1, 1, Some(1)),
                ("region = 'missing' AND v >= 0", 1, 0, Some(1)),
                (unstorable.as_str(), 0, 0, None),
                ("v >= 25", 1, 13, Some(1)),
                ("x >= 0.0 AND w IS NOT NULL", 1, 13, Some(2)),
            ],
        )
        .await;
        fixture
            .check(
                "SELECT w, COUNT(*), SUM(v) FROM c WHERE region = 'eu' AND v >= 25 \
                 GROUP BY w ORDER BY w",
                1,
            )
            .await;

        // No key holds the unstorable region, so its job has no range to read. It keeps the
        // check on v and sends it nowhere, so no row is checked.
        let explain = values(
            fixture.context.datafusion(),
            &format!("EXPLAIN SELECT COUNT(*), SUM(v) FROM c WHERE {unstorable}"),
        )
        .await
        .unwrap();
        assert!(
            explain.iter().any(|row| {
                let plan = row[1].to_string();
                plan.contains("KvAggregateExec")
                    && plan.contains("exact=false, row_recheck=false, ranges=0, ")
            }),
            "a job that reads nothing must report no row check: {explain:?}"
        );

        // CASE arms that divide by the same zero share one argument, so the aggregate is
        // reduced with a check on v alone.
        fixture
            .check(
                "SELECT MIN(CASE WHEN v = 25 THEN x / -0.0 WHEN v = 26 THEN x / -0.0 END) \
                 FROM c WHERE region = 'eu'",
                1,
            )
            .await;

        // Arms that divide by zeros of opposite sign give infinities of opposite sign, so they
        // are different arguments and the aggregate stays in DataFusion.
        let sql = "SELECT MIN(CASE WHEN v = 25 THEN x / 0.0 WHEN v = 26 THEN x / -0.0 END) \
                   FROM c WHERE region = 'eu'";
        fixture.rows.reductions.lock().unwrap().clear();
        let native = values(&fixture.native, sql).await.unwrap();
        assert_eq!(native, [[ScalarValue::Float64(Some(f64::NEG_INFINITY))]]);
        assert_eq!(
            values(fixture.context.datafusion(), sql).await.unwrap(),
            native,
            "{sql}"
        );
        assert!(
            fixture.rows.reductions.lock().unwrap().is_empty(),
            "arms with different values must not share one reducer argument: {sql}"
        );

        // The ranges of these predicates admit rows that fail a constraint on seq, and the
        // worker cannot read seq from the key, so aggregation stays in DataFusion.
        for sql in [
            "SELECT COUNT(*), SUM(v) FROM c WHERE region IN ('eu', 'us') AND seq <= 2",
            "SELECT COUNT(*), SUM(v) FROM c WHERE seq <= 2",
            "SELECT COUNT(*), SUM(v) FROM c WHERE seq = 1 AND v >= 1",
        ] {
            fixture.rows.reductions.lock().unwrap().clear();
            assert_eq!(
                values(fixture.context.datafusion(), sql).await.unwrap(),
                values(&fixture.native, sql).await.unwrap(),
                "{sql}"
            );
            assert!(
                fixture.rows.reductions.lock().unwrap().is_empty(),
                "a constraint the ranges leave open must not lose its check: {sql}"
            );
        }

        // Every key column of this table has a fixed width, so the worker can read the ones
        // the ranges leave open: a column after a range or an IN list, and a column after an
        // unconstrained one.
        let grid: Vec<(i64, i64, i64)> = (0..3)
            .flat_map(|a| (1..4).flat_map(move |b| (2..5).map(move |c| (a, b, c))))
            .collect();
        let floats = [
            Some(f64::NAN),
            Some(-0.0),
            Some(0.0),
            Some(1.5),
            None,
            Some(-1.0),
            Some(f64::INFINITY),
        ];
        let value = |&(a, b, c): &(i64, i64, i64)| a * 100 + b * 10 + c;
        let float = |idx: usize| floats[idx % floats.len()];
        fixture
            .install_indexed_table(
                "grid",
                vec![
                    TableColumnConfig::new("a", DataType::Int64, false),
                    TableColumnConfig::new("b", DataType::Int64, false),
                    TableColumnConfig::new("c", DataType::Int64, false),
                    TableColumnConfig::new("v", DataType::Int64, false),
                    TableColumnConfig::new("x", DataType::Float64, true),
                ],
                &["a", "b", "c"],
                vec![],
                grid.iter()
                    .enumerate()
                    .map(|(idx, key)| KvRow {
                        values: vec![
                            CellValue::Int64(key.0),
                            CellValue::Int64(key.1),
                            CellValue::Int64(key.2),
                            CellValue::Int64(value(key)),
                            float(idx).map_or(CellValue::Null, CellValue::Float64),
                        ],
                    })
                    .collect(),
                vec![
                    Arc::new(Int64Array::from_iter_values(grid.iter().map(|key| key.0))),
                    Arc::new(Int64Array::from_iter_values(grid.iter().map(|key| key.1))),
                    Arc::new(Int64Array::from_iter_values(grid.iter().map(|key| key.2))),
                    Arc::new(Int64Array::from_iter_values(grid.iter().map(value))),
                    Arc::new(Float64Array::from_iter((0..grid.len()).map(float))),
                ],
            )
            .await;
        check_worker_filters(
            &fixture,
            "grid",
            &["COUNT(*), SUM(v)", "MIN(v), COUNT(x)"],
            &[
                ("a = 1 AND b = 2 AND c = 3", 1, 1, None),
                ("a = 1 AND b = 2 AND c >= 3", 1, 2, None),
                ("a = 1 AND v >= 123", 1, 9, Some(1)),
                ("a = 1 AND b >= 2 AND c = 3", 1, 6, Some(1)),
                ("a = 1 AND b IN (1, 3) AND c >= 3", 2, 6, Some(1)),
                ("a IN (1, 2) AND b = 2", 2, 18, Some(1)),
                ("a >= 1 AND b = 2 AND c = 3", 1, 18, Some(2)),
                ("a = 1 AND c = 3", 1, 9, Some(1)),
                ("b = 2", 1, 27, Some(1)),
                ("a > 0 AND a < 2 AND b >= 2 AND v < 1000", 1, 6, Some(1)),
                ("a = 1 AND b = 2 AND c >= 3 AND x >= 0.0", 1, 2, Some(1)),
                (
                    "a = 1 AND b = 2 AND c IN (2, 4) AND x IS NULL",
                    2,
                    2,
                    Some(1),
                ),
                ("a = 2 AND b <= 2 AND x > 0.0 AND v >= 212", 1, 6, Some(2)),
            ],
        )
        .await;
    }

    /// Installs the table `events` with primary key `(tenant, id)`, `rows` rows, an index on the
    /// text column `status` that covers `amount`, and an index on `kind` that covers nothing
    /// more. A worker reads no key column behind `status`, and every key column behind `kind`.
    async fn install_events(fixture: &Fixture, rows: i64) {
        let statuses = ["open", "held", "closed"];
        let scores = [
            Some(f64::NAN),
            Some(-0.0),
            Some(0.0),
            Some(1.5),
            None,
            Some(-1.0),
        ];
        let tenant = |row: i64| row / (rows / 3);
        let status = |row: i64| statuses[row as usize % 3];
        let amount = |row: i64| (row % 5 != 0).then_some(row * 10);
        let score = |row: i64| scores[row as usize % 6];
        fixture
            .install_indexed_table(
                "events",
                vec![
                    TableColumnConfig::new("tenant", DataType::Int64, false),
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("status", DataType::Utf8, false),
                    TableColumnConfig::new("kind", DataType::Int64, false),
                    TableColumnConfig::new("amount", DataType::Int64, true),
                    TableColumnConfig::new("score", DataType::Float64, true),
                ],
                &["tenant", "id"],
                vec![
                    IndexSpec::new("status_idx", vec!["status".to_string()])
                        .unwrap()
                        .with_cover_columns(vec!["amount".to_string()]),
                    IndexSpec::new("kind_idx", vec!["kind".to_string()]).unwrap(),
                ],
                (0..rows)
                    .map(|row| KvRow {
                        values: vec![
                            CellValue::Int64(tenant(row)),
                            CellValue::Int64(row),
                            CellValue::Utf8(status(row).to_string()),
                            CellValue::Int64(row % 4),
                            amount(row).map_or(CellValue::Null, CellValue::Int64),
                            score(row).map_or(CellValue::Null, CellValue::Float64),
                        ],
                    })
                    .collect(),
                vec![
                    Arc::new(Int64Array::from_iter_values((0..rows).map(tenant))),
                    Arc::new(Int64Array::from_iter_values(0..rows)),
                    Arc::new(StringArray::from_iter_values((0..rows).map(status))),
                    Arc::new(Int64Array::from_iter_values((0..rows).map(|row| row % 4))),
                    Arc::new(Int64Array::from_iter((0..rows).map(amount))),
                    Arc::new(Float64Array::from_iter((0..rows).map(score))),
                ],
            )
            .await;
    }

    #[tokio::test]
    async fn index_jobs_check_only_the_constraints_index_ranges_leave_open() {
        let fixture = Fixture::new().await;
        install_events(&fixture, 12).await;

        // The bounds of a status range fix status, then bound tenant, and bound id once tenant
        // is fixed. The worker cannot read tenant or id behind the text key, and does not have
        // to. It checks the covered amount alone.
        check_worker_filters(
            &fixture,
            "events",
            &["COUNT(*), SUM(amount)", "MIN(amount)"],
            &[
                ("status = 'open'", 1, 4, None),
                ("status = 'open' AND tenant = 1", 1, 1, None),
                ("status = 'held' AND tenant = 1 AND id >= 5", 1, 1, None),
                ("status IN ('open', 'held') AND tenant >= 1", 2, 5, None),
                ("status = 'open' AND amount >= 20", 1, 4, Some(1)),
                (
                    "status = 'held' AND tenant = 1 AND amount IS NOT NULL",
                    1,
                    2,
                    Some(1),
                ),
            ],
        )
        .await;
        fixture
            .check(
                "SELECT amount, COUNT(*) FROM events WHERE status = 'held' AND tenant = 1 \
                 GROUP BY amount ORDER BY amount",
                1,
            )
            .await;

        // Every key column behind the fixed-width kind key is readable, so the worker checks
        // the ones the bounds leave open: id behind a free tenant, and tenant behind a kind
        // range.
        check_worker_filters(
            &fixture,
            "events",
            &["COUNT(*), MAX(id)", "MIN(tenant)"],
            &[
                ("kind = 3 AND tenant = 1", 1, 1, None),
                ("kind = 3 AND tenant >= 1", 1, 2, None),
                ("kind = 3 AND id >= 5", 1, 3, Some(1)),
                ("kind >= 2 AND tenant = 1", 1, 5, Some(1)),
            ],
        )
        .await;

        // The status index does not cover score, so this job reads the primary key. Its ranges
        // enforce tenant, and the worker checks status in the row.
        check_worker_filters(
            &fixture,
            "events",
            &["MAX(score)"],
            &[("status = 'open' AND tenant = 1", 1, 4, Some(1))],
        )
        .await;

        // The bounds leave these constraints on id and tenant open, and the worker cannot read
        // either behind the text key, so aggregation stays in DataFusion.
        for sql in [
            "SELECT COUNT(*), SUM(amount) FROM events WHERE status = 'open' AND id >= 5",
            "SELECT COUNT(*), SUM(amount) FROM events WHERE status = 'open' AND tenant IN (0, 2)",
        ] {
            fixture.rows.reductions.lock().unwrap().clear();
            assert_eq!(
                values(fixture.context.datafusion(), sql).await.unwrap(),
                values(&fixture.native, sql).await.unwrap(),
                "{sql}"
            );
            assert!(
                fixture.rows.reductions.lock().unwrap().is_empty(),
                "a constraint the ranges leave open must not lose its check: {sql}"
            );
        }

        // EXPLAIN reports a job as exact when its ranges enforce the whole predicate, and a row
        // check when the job sends a worker filter.
        for (predicate, reported) in [
            (
                "status = 'open' AND tenant = 1",
                "exact=true, row_recheck=false, ranges=1, ",
            ),
            (
                "status = 'open' AND amount >= 20",
                "exact=false, row_recheck=true, ranges=1, ",
            ),
        ] {
            let explain = values(
                fixture.context.datafusion(),
                &format!("EXPLAIN SELECT COUNT(*), SUM(amount) FROM events WHERE {predicate}"),
            )
            .await
            .unwrap();
            assert!(
                explain.iter().any(|row| {
                    let plan = row[1].to_string();
                    plan.contains("mode=secondary_index(status_idx, lexicographic)")
                        && plan.contains(reported)
                }),
                "{predicate} must report {reported}: {explain:?}"
            );
        }

        // A z-order key interleaves its columns, so its ranges enforce neither bound and the
        // worker checks both.
        let points: Vec<(i64, i64)> = (0..5).flat_map(|x| (0..5).map(move |y| (x, y))).collect();
        fixture
            .install_indexed_table(
                "points",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("x", DataType::Int64, false),
                    TableColumnConfig::new("y", DataType::Int64, false),
                ],
                &["id"],
                vec![IndexSpec::z_order("xy", vec!["x".to_string(), "y".to_string()]).unwrap()],
                points
                    .iter()
                    .map(|&(x, y)| KvRow {
                        values: vec![
                            CellValue::Int64(x * 5 + y),
                            CellValue::Int64(x),
                            CellValue::Int64(y),
                        ],
                    })
                    .collect(),
                vec![
                    Arc::new(Int64Array::from_iter_values(
                        points.iter().map(|&(x, y)| x * 5 + y),
                    )),
                    Arc::new(Int64Array::from_iter_values(
                        points.iter().map(|point| point.0),
                    )),
                    Arc::new(Int64Array::from_iter_values(
                        points.iter().map(|point| point.1),
                    )),
                ],
            )
            .await;
        fixture.rows.reductions.lock().unwrap().clear();
        fixture
            .check_reduced(
                "SELECT COUNT(*), SUM(id) FROM points WHERE x >= 1 AND x <= 2 AND y >= 1 AND y <= 2",
            )
            .await;
        let requests = fixture.rows.reductions.lock().unwrap();
        assert!(
            !requests.is_empty()
                && requests.iter().all(|request| {
                    request
                        .params
                        .filter
                        .as_option()
                        .is_some_and(|filter| filter.checks.len() == 2)
                }),
            "a z-order job must keep the whole worker filter: {requests:?}"
        );
    }

    #[tokio::test]
    async fn worker_filters_keep_the_checks_key_ranges_do_not_enforce() {
        let fixture = Fixture::new().await;
        for (sql, checks) in [
            (
                "SELECT COUNT(*), SUM(amount) FROM orders WHERE id >= 2",
                None,
            ),
            (
                "SELECT COUNT(*), SUM(amount) FROM orders WHERE id >= 2 AND status = 'open'",
                Some(1),
            ),
            (
                "SELECT COUNT(*), SUM(amount) FROM orders WHERE status = 'open'",
                Some(1),
            ),
        ] {
            fixture.check(sql, 1).await;
            let requests = fixture.rows.reductions.lock().unwrap();
            assert_eq!(
                requests[0]
                    .params
                    .filter
                    .as_option()
                    .map(|filter| filter.checks.len()),
                checks,
                "the worker must check every constraint the ranges leave open: {sql}"
            );
        }

        // The primary key alone would enforce this predicate. The planner reads the index on b,
        // and its ranges enforce the bound on b only, so they also hold rows of other a values
        // and the worker checks a.
        let pairs = [(1, 1), (1, 2), (1, 3), (2, 2), (2, 3)];
        fixture
            .install_indexed_table(
                "pairs",
                vec![
                    TableColumnConfig::new("a", DataType::Int64, false),
                    TableColumnConfig::new("b", DataType::Int64, false),
                    TableColumnConfig::new("v", DataType::Int64, false),
                ],
                &["a", "b"],
                vec![IndexSpec::new("b_idx", vec!["b".to_string()])
                    .unwrap()
                    .with_cover_columns(vec!["v".to_string()])],
                pairs
                    .iter()
                    .map(|&(a, b)| KvRow {
                        values: vec![
                            CellValue::Int64(a),
                            CellValue::Int64(b),
                            CellValue::Int64(a * 10 + b),
                        ],
                    })
                    .collect(),
                vec![
                    Arc::new(Int64Array::from_iter_values(
                        pairs.iter().map(|pair| pair.0),
                    )),
                    Arc::new(Int64Array::from_iter_values(
                        pairs.iter().map(|pair| pair.1),
                    )),
                    Arc::new(Int64Array::from_iter_values(
                        pairs.iter().map(|&(a, b)| a * 10 + b),
                    )),
                ],
            )
            .await;
        let sql = "SELECT COUNT(*), SUM(v) FROM pairs WHERE a = 1 AND b >= 2";
        fixture.check(sql, 1).await;
        assert_eq!(fixture.rows.scanned_rows.load(AtomicOrdering::Relaxed), 4);
        assert_eq!(
            fixture.rows.reductions.lock().unwrap()[0]
                .params
                .filter
                .as_option()
                .map(|filter| filter.checks.len()),
            Some(1),
            "the worker must check the constraint the index ranges leave open: {sql}"
        );
    }
}
