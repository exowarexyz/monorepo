# Query planning in exoware-sql

This guide explains how [`exoware-sql`](../rs/README.md) turns SQL into Store reads:
which predicates narrow key ranges, which aggregates the Store computes, and how to
read `EXPLAIN` output to check a plan before running an expensive query. Read the
crate README first for table, key, and index design.

## Access paths

DataFusion plans each query, and `exoware-sql` chooses how each table scan reads the
Store. A predicate that fixes every primary-key column to a finite set of values uses
bounded point lookups, with results restored to key order. The points enforce the
supported constraints on key columns, so rows are rechecked only when the query has
another predicate, such as one on a value column or an expression on a key column.
Without point lookups, the planner ranks the primary key and each secondary index by how
many leading key columns the predicate constrains, whether the index covers every
projected and filtered column, the index layout, and the number of key ranges.

A point lookup and a scan under a `LIMIT` report the most rows they can return as an
estimate to DataFusion. When the estimate is below DataFusion's row threshold for a
collected build side (`hash_join_single_partition_threshold_rows`), a hash join can
collect that scan and skip hash repartitioning of its inputs.

A covering index returns rows without touching base rows, and without filtering the
decoded rows when its key ranges enforce the whole predicate. A non-covering index first
applies the predicates it can check from the index entry, then fetches the surviving
base rows in bounded batches and checks the complete predicate against each one. When
the index key ranges enforce the whole predicate, a `LIMIT` sizes each request for index
entries and base rows by the rows still needed. A request that returns its full limit
without meeting the `LIMIT` ends that sizing. The scan then reads the rest of the range
without a limit, and each lookup fetches twice as many base rows as the one before until
a lookup holds at least 2048.

A non-covering lexicographic index also serves a sort when one key range enforces the
whole predicate and the requested order follows the index key after any fixed equality
prefix. For example, an index on `(account, height)` with primary key `id` serves
`SELECT * FROM orders WHERE account = 7 ORDER BY height DESC, id DESC LIMIT 10` by reading
the last ten index entries of the account and fetching their base rows. A filter on a
column outside the index keeps the sort and reads every match. A computed output column,
such as `amount + 1`, keeps the `LIMIT` from sizing requests.

Compatible lexicographic covering indexes also serve DataFusion's sort and `LIMIT`
pushdown, including reverse traversal after a fixed equality prefix. A scan with no
filter also moves to such an index when the index key order matches a requested order
that the primary key cannot serve, so
`ORDER BY s LIMIT 7` over an index on `s` reads seven index entries. Equality on a
`Float64` zero matches both signed zeros, so it does not fix a prefix.

A scan over several primary-key or covering-index ranges can read them with `RangeMany`.
With no `LIMIT` and no pushed-down order, one request reads up to 4096 ranges at one
Store sequence, and rows of different ranges interleave. A scan with more ranges sends
several requests, one after another, and each reads its own sequence. With a `LIMIT` or
a pushed-down order, each request reads the range being emitted as far as the `LIMIT`
allows and reads ahead up to 63 ranges after it. It reads ahead fewer ranges than rows
still needed. The scan holds at most one output batch of entries read ahead and at most
16 MiB of them. It drops entries past that and reads them again when their range's turn
comes. A range read ahead that returns fewer entries than it was asked for, all of them
held, needs no request of its own. A scan for one row and a scan through a non-covering
index read their ranges one at a time.

## Predicate pushdown

SQL predicates retain DataFusion semantics, including casts, functions, and null
handling. `exoware-sql` extracts the predicate forms below to prune key ranges on
primary-key and index key columns. Row scans evaluate remaining predicates on decoded
batches before materializing the other projected columns. Key-range pruning departs from
those semantics in one way. A row outside the pruned key ranges is never read, so an error
that a predicate would raise on that row, such as a division by zero in another conjunct,
does not occur.

| Column type | `=` | `<` `<=` `>` `>=` | `IN (...)` | `IS NULL`, `IS NOT NULL` |
|---|---|---|---|---|
| `Int64`, `UInt64` | yes | yes | yes | yes |
| `Utf8`, `FixedSizeBinary` | yes | no | yes | yes |
| `Float64`, `Date32`, `Date64`, `Timestamp`, `Decimal128`, `Decimal256` | yes | yes | no | yes |
| `Boolean` | yes | no | no | yes |

A chain of `OR` equalities on one column, such as `region = 'us' OR region = 'eu'`, is
treated as an `IN` list. A Boolean column used as a predicate, its negation, `IS TRUE`,
and `IS FALSE` count as equality on that column.

Composite keys are constrained left to right. Equality on leading columns fixes the
key prefix, and the first column with a range constraint, or with no constraint, sets
the scan bounds. With a primary key of `(entity, version)`:

| Predicate | Key ranges |
|---|---|
| `entity = X AND version <= V` | `[X, 0]` to `[X, V]` |
| `entity = X` | `[X, 0]` to `[X, MAX]` |
| `entity IN (X, Y)` | `[X, 0]` to `[X, MAX]` and `[Y, 0]` to `[Y, MAX]` |
| no primary-key constraint | the whole table |

A secondary index key continues with the primary-key columns, so the same rule runs
through both. In that suffix only an `Int64` or `UInt64` range narrows the key range.
An index range whose lower bound is longer than any key the Store namespace holds is
not read, because every matching row also lies in a range that is. A listed value
whose index key fits the Store's 254-byte key limit but not the namespace therefore
costs no request on the index, and the other values keep their ranges. When no range
is left, or a listed value's index key passes the 254-byte limit, the index is not
used and the query reads the primary key.
`EXPLAIN` reports `exact=true` for an index scan only when the planner can show that
the range bounds enforce the whole predicate. It does not attempt this for a z-order
index. An exact scan passes a `LIMIT` to the Store. Over a covering index it skips the
filter on decoded rows. Over a non-covering index it keeps both of its checks, on index
entries before the lookup and on base rows after it. With `exact=false` the scan checks
each entry itself and applies a `LIMIT` after those checks, without passing it to the
Store.

## Aggregate pushdown

Supported single-table aggregates run through the Store's `ReduceMany` RPC. Store workers
return partial aggregate states or distinct group keys instead of input rows, and
DataFusion's final aggregate merges them. Use `EXPLAIN` to confirm the plan contains a
`KvAggregateExec`. Any shape outside the rules below uses the normal scan and
DataFusion aggregation.

### Supported shapes

- **Aggregates:** `COUNT`, `SUM`, `MIN`, `MAX`, and numeric `AVG` returning a double
  (pushed as a sum and a count). Group-only queries and `SELECT DISTINCT` use the same
  grouping path. Aggregates with `DISTINCT`, such as `COUNT(DISTINCT x)`, run in
  DataFusion. A finite `LIMIT` that reaches a group-only aggregate, directly or through
  projections and subquery aliases, keeps it in DataFusion, where streaming and
  `DISTINCT` limit optimizations apply.
- **Expressions:** columns, literals, numeric `+`, `-`, `*`, `/`, negation of a signed
  64-bit integer expression, `lower`, and `date_trunc('day', ...)` on timestamps without
  a timezone. Aliases and transparent projection chains are resolved. Identity casts,
  compatible string representations, decimal precision widening without rescaling, and
  integer-to-double `CAST` and `TRY_CAST` are pushed. Narrowing casts, negation of a
  double, other functions, timezone-tagged timestamps, and row limits between the scan
  and the aggregate stay in DataFusion.
- **Filters:** aggregate `FILTER` clauses and equivalent `CASE` guards are pushed when
  every predicate is exactly representable by the Store predicate compiler. A scalar
  aggregate applies its filter before evaluating its argument, so the filter also
  narrows the access path. A grouped aggregate evaluates its argument before its filter,
  so precomputed grouped arguments remain eligible. A precomputed expression beneath a
  scalar `FILTER` or a `CASE` guard is followed only when it cannot raise. That covers
  columns, literals, and comparisons, `IS [NOT] NULL`, `IN`, `AND`, `OR`, and `NOT` over
  them, so a condition that several `CASE` expressions share can be pushed. Any other
  precomputed expression keeps the aggregate in DataFusion. Pushing it would evaluate it
  after the guard and could suppress an error it raises.
- **Access path:** every filter, group, and aggregate input must be available from the
  chosen primary-key range or index. Primary-key ranges can filter on stored values
  at the worker, so unindexed predicates do not require returning rows. A covering
  index narrows the scanned range. Variable-width key columns, and key columns after
  them, have no fixed byte offset, so they are read from stored index values when
  available and otherwise fall back to native decoding. A filter on such a column needs
  no worker check when the key ranges enforce it, as primary-key ranges do for
  `region = 'eu'` on a primary key of `(region, seq)`. The worker then checks only the
  other filters, such as `v >= 25` in `region = 'eu' AND v >= 25`. The ranges of a
  lexicographic index enforce filters the same way, on its key columns and on the
  primary-key columns that follow them, so `status = 'open' AND tenant = 1` over an
  index on `status` and a primary key of `(tenant, id)` needs no worker check either.
  The ranges of a z-order index enforce no single filter, so its worker checks them all.

### Semantics

Workers apply each request's row predicate before updating aggregate state, because raw
range bounds can include rows that scan-time key checks would exclude. A request carries
only the filters its key ranges do not enforce, and no predicate when they hold exactly
the rows the filters accept.
Workers evaluate expressions with DataFusion and Arrow, so results follow ordinary
DataFusion semantics:

- Integer addition, subtraction, multiplication, negation, and sums wrap on overflow.
  Integer division truncates and reports division by zero and overflow as errors.
  Floating division follows IEEE rules, including zero divisors.
- `AVG` converts each integer input to a double before accumulating. NULLs follow SQL
  aggregate rules.
- Floating-point results, including `NaN` extrema, follow DataFusion's partial and
  final aggregation and can vary with range partitioning and merge order. A float `SUM`
  or `AVG` also depends on how the Store pages a range's rows, since each page is summed
  on its own.
- A pushed aggregate reports payload decoding and expression errors as query errors.
  Requests without value-dependent expressions skip payload decoding. A plain base-row
  scan skips undecodable payloads, so queries over corrupt data can behave differently
  across plans.
- Aggregates with native `FILTER` clauses keep every group, even groups where no row
  passes a filter. When every aggregate has a `CASE` guard, a job that lists every
  group keeps the groups that no guard selects, and a guarded aggregate can share that
  job.

### Execution

Each aggregate runs one or more Reduce jobs. A job is one set of reducers, group keys and
row filter, reduced over each of the job's key ranges. Aggregates that share ranges,
grouping expressions, and a row filter share one job, including grouped aggregates with
different native filters. Output columns keep their original order. A group-only query
uses one job.

A guarded aggregate can also join a job that its query runs anyway, either for an
unguarded aggregate or to list the groups, and apply its guard as its own filter. It
joins only when the worker can evaluate the guard on that job's access path and the
job's key ranges, group keys, and row filter stay the same. Under those conditions a
scalar `FILTER` qualifies with any argument, because the worker applies it before
evaluating the argument. A `CASE` guard qualifies when its value is a column, a literal,
or a row count. A grouped aggregate would evaluate any other value on rows the guard
excludes. Every other guard keeps a job of its own over the ranges it selects. A
`FILTER` on a text key column is one of them, because the worker has no field reference
for that column.

An aggregate sends every range of every job in one `ReduceMany` request through the
query's read session, so all of its jobs read one Store sequence. A request lists a
job's params once, and the job's ranges refer to them. Results come back in request
order, job by job and range by range, and merge in that order. A request holds at most
4096 ranges. An aggregate with more sends several requests, one after another. Each of
those reads its own sequence, so such an aggregate can mix Store states. A job whose
ranges fall in two requests has its params in both.

The Store decides how many ranges it reduces at once (16 by default on a multi-thread
runtime, set with `QueryState::with_reduce_many_concurrency` in
[`exoware-server`](../../server/README.md)), so `target_partitions` does not limit
pushed reductions, and one aggregate runs on one Store server. The Store sends a
response frame when it holds 4096 results or groups or about 16 MiB, or when the last
range ends. Opening the request and reading its first frame are retried on transient
errors. When an aggregate's results fit one frame, every range has been reduced by the
time that frame arrives, so only a failure while the response then closes is left without
a retry. A larger aggregate fails on an error after its first frame. The Store client's
request timeout covers the wait for the first frame, which for a one-frame aggregate is
the whole aggregate. When a range fails, the query fails once the ranges before it have
finished.

Workers stream completed groups in batches, and the coordinator's final aggregate uses
the query's memory pool and spill configuration. Both stages keep groups in memory by
default. Workers configure their own memory pool and spilling through
`QueryState::with_runtime_env` in [`exoware-server`](../../server/README.md).

`EXPLAIN ANALYZE` reports metrics on each `KvAggregateExec`. Its `output_rows` counts the
partial-state rows it hands to the final aggregate: one per scalar range, and one per
group of each grouped range, so the count can exceed the number of result rows.
`store_requests` counts the `ReduceMany` requests it sent and `store_ranges` the ranges
those requests carried. `elapsed_compute` covers decoding their responses and excludes
time spent waiting for the Store.

In `EXPLAIN FORMAT TREE`, a `jobs` line in the `KvAggregateExec` box names its
jobs. When there are several, each field lists one value per job in that order,
separated by semicolons.

## Reading EXPLAIN output

`EXPLAIN` returns `plan_type` and `plan` rows. The `physical_plan` row contains a
`KvScanExec` for each row scan and a `KvAggregateExec` for each pushed aggregate. A
`KvAggregateExec` lists one access path per Reduce job. `EXPLAIN ANALYZE` runs the
query and adds runtime metrics. A `KvScanExec` reports `output_rows`, `elapsed_compute`
for the time it spent computing and not waiting on the Store, and `store_requests`.
`store_requests` counts the Store reads a node started. A retry that the SDK makes
inside one read is not counted.

| Field | Meaning |
|---|---|
| `mode=primary_key` | Scans the table's primary-key range. |
| `mode=primary_key_points` | Looks up the primary keys the predicate lists. |
| `mode=secondary_index(<name>, <layout>)` | Scans the named index with a `lexicographic` or `z_order` layout. |
| `predicate=...` | The predicate pushed to the scan, or `<none>`. |
| `exact=true` | The key ranges or points enforce the whole pushed predicate. |
| `row_recheck=true` | The rows the scan reads pass through a row filter. A scan filters decoded rows with the pushed predicate, and a Reduce job filters with the part its key ranges do not enforce. The field describes the plan, so it holds even when execution ends before reading a row, as under `LIMIT 0`. With `exact=true` this is the lookup scan of a non-covering index, which checks index entries before the lookup and base rows after it. With `ranges=0` it is `false` because nothing is read. |
| `ranges=<N>` | The number of key ranges read, or of keys looked up. |
| `full_scan_like=true` | The primary-key ranges are broad enough to resemble a full table scan. |
| `constrained_prefix=<N>` | The number of leading key columns the predicate constrains. |

`EXPLAIN FORMAT TREE` writes the fields of each `KvScanExec` and `KvAggregateExec` in its
box, one per line, with line breaks in values escaped. DataFusion wraps long values and
cuts a box after 30 lines, so a long predicate or many jobs can hide later fields.
`EXPLAIN` without `FORMAT TREE` always shows every field.

An indexed scan with a residual check, for `WHERE status = 'open' AND amount_cents >= 5`
over an index on `status`:

```text
KvScanExec: fetch=None, direction=None, mode=secondary_index(status_idx, lexicographic), predicate=status = 'open' AND amount_cents >= 5, exact=false, row_recheck=true, ranges=1, full_scan_like=false, constrained_prefix=1, query_stats=streamed_range(detail.extra: server-defined metadata)
```

The index enforces `status = 'open'` and narrows the key range, and each candidate row
is rechecked for `amount_cents >= 5`.

A pushed grouped aggregate, for
`SELECT status, SUM(amount_cents) ... WHERE status = 'open' GROUP BY status`:

```text
KvAggregateExec: grouped=true, seed_job=none, aggregate_jobs=[job0{mode=secondary_index(status_idx, lexicographic), predicate=status = 'open', exact=true, row_recheck=false, ranges=1, full_scan_like=false, constrained_prefix=1}], query_stats=reduce_many(detail.extra: none)
```

Here the worker reads only the `status_idx` range, which holds exactly the open rows,
and returns partial sums that DataFusion merges. This is the plan to aim for with
selective grouped aggregates.

`mode=primary_key` with `predicate=<none>` or `full_scan_like=true`, or an unexpectedly
large `ranges` count, signals a broad scan. So does a secondary index with
`constrained_prefix=0` and `fetch=None`, the plan for a sort that reads a whole index in
key order. To improve a broad scan, add or choose a more selective index, cover the
columns the query reads so the index can answer it alone, or rewrite the predicate so
more of it constrains leading key columns.

## Key layout

Each Store key starts with the schema's `StoreKeyPrefix`, followed by one family byte.
The high four bits of the family byte hold the table's position in the schema. The low
four bits are `0` for base rows and `1` through `15` for the table's secondary indexes
in declaration order. One byte therefore limits a schema to 16 tables and each table
to 15 indexes.

- Base row: `[family][primary key columns...]`
- Secondary index entry: `[family][index key columns...][primary key columns...]`

Key columns use order-preserving encodings, so Store key order matches SQL order on
those columns. Values are serialized with `commonware-codec` in the SDK's stored-row
format.
