# exoware-server

[![Crates.io](https://img.shields.io/crates/v/exoware-server.svg)](https://crates.io/crates/exoware-server)
[![Docs.rs](https://docs.rs/exoware-server/badge.svg)](https://docs.rs/exoware-server)

Serve the Exoware API with your own storage backend, or run the
[simulator](../examples/simulator/README.md) for local development.

## Serve a backend

This crate adapts storage capabilities to Exoware's ConnectRPC services.
Implement the [backend traits](src/engine.rs) `Ingest`, `Query`, `Prune`, `Log`,
and `Retention` to serve the complete API. `Query` and `Log` also require
`Sequence` to report the local sequence frontier. Implementing these capability
traits also satisfies `StoreEngine`.

Once your backend implements those traits, this function serves it on localhost:

```rust
use exoware_server::{connect_stack, ingest::transport, AppState, StoreEngine};
use std::sync::Arc;
use tokio::net::TcpListener;

async fn serve<E: StoreEngine>(engine: Arc<E>) -> std::io::Result<()> {
    let service = connect_stack(AppState::new(engine));
    let listener = TcpListener::bind("127.0.0.1:8080").await?;
    transport::serve(listener, service, std::future::pending()).await
}
```

Call this function from a Tokio runtime. Replace `std::future::pending()` with
your shutdown future to stop accepting connections and drain active requests.
Shutdown signals open subscriptions at once, so a client that is reading sees
a resumable `UNAVAILABLE` error. `serve` returns as soon as every connection
has closed. Connections still open 30 seconds after shutdown began are closed,
cutting off any response still in progress, so a client cannot hold the
process open. To choose a different limit for a deployment, call
`transport::serve_with_config` with a `ServeConfig` whose `shutdown_timeout`
you set.
The [simulator](../examples/simulator/src/server.rs) shows a concrete backend
and an Axum router with a health endpoint.

Use `ingest::transport::serve` for services that accept Put requests. It supplies
the connection controls needed to terminate unfinished HTTP/1 uploads at their
deadline, even when response writes are blocked. HTTP/2 cleanup failure terminates
the affected stream. These bounds also apply while the listener drains requests
during shutdown.

To serve capabilities in separate components, construct the relevant
`IngestState`, `QueryState`, `PruneState`, `RetentionState`, or `StreamState`.

`with_subscription_lifetime` on `AppState` or `StreamState` bounds how long
one subscription stays open. Each subscription ends with the same resumable
`UNAVAILABLE` error as shutdown, at a jittered time no later than the maximum,
so resuming clients reconnect and a load balancer can place them elsewhere. It
is off by default, because clients that do not resume would see each close as
the end of their stream. Backends with their own `log.stream.v1` `Subscribe`
handler can wrap their response with `bound_subscription` and the request's
`ShutdownSignal` to get the same behavior.

A query worker must be able to serve batches before announcing them, as required
by the [stream coordination contract](src/stream.rs). `AppState` shares a local
`StreamHub` between ingest and stream services. In a split deployment, provide
a remote notification path that advances the query worker's local
`StreamNotifier` only after that worker can serve the announced batches.

## Implement writes and reads

`Ingest::put` receives a borrowed `&mut PutInput`. Consume its batches into
preparation storage, then call `finish().await` and require success before
submitting anything for publication. Use `message_bound().await` to size
preparation allocations, but rely on `finish()` to validate the complete
request. Even when the backend rejects a batch through `input.reject(...)`,
continue consuming through EOF and call `finish()` so the adapter can apply
the [error precedence in the Ingest contract](src/engine.rs). The
[simulator's write path](../examples/simulator/src/rocks.rs) follows this
preparation, validation, and publication lifecycle.

Ownership must follow any work that outlives the request. Keep admission
reservations with the allocations and work they protect, so detached decoding
and accepted writer work retain their reservations if the requesting future is
cancelled. Accepted writes must also advance the supplied notifier after
durable publication. The [PutInput](src/ingest/input.rs) methods
`request_lease`, `reserve_bytes`, and `notifier` transfer that ownership through
the [admission leases](src/ingest/admission.rs) and notifier.

## Implement query reads

The [query interface](src/query.rs) serves six RPCs with four methods.

| Method | Result | Used by |
|---|---|---|
| `get` | Optional value with sequence and detail | Get |
| `get_many` | One lookup cursor | GetMany |
| `range` | One ordered range cursor | Range, Reduce |
| `range_many` | One cursor per input in request order | RangeMany, ReduceMany |

The three cursor methods return `AtSequence`. Its `value` holds the cursor
or vector of cursors. Its `sequence_number` identifies the selected snapshot.
Pin a single snapshot when opening a group,
even for cursors first read much later. The server checks the selected
sequence against the requested minimum before consuming the cursors.
The default `range` opens a group of one. Override it for a cheaper single
open or when only single reads need metadata. The [simulator](../examples/simulator/src/rocks.rs)
creates iterators when the group opens and seeks on the first pull. This
pins ranges across subsequent commits. A pruning compaction can still
remove rows between iterator creations or between lookup batches.

To migrate a backend, replace `RangeScan` and `GetManyScan` with
`BatchCursor`. Both kinds of cursor advance with `next_batch(self, request)`.
The range item is a key and value pair. A lookup pairs the requested key
with an optional value, including a result for each miss. The server sends
distinct keys to a lookup cursor. It restores duplicates as results arrive,
which may be out of order.

A pull owns the cursor until it returns the items, detail and an optional
continuation. Return at most the requested item count. When a byte target is
set, count key and value bytes and let an oversized first item through alone.
A terminal batch can contain rows. An empty batch always ends the read and
may carry final detail. Callers process items and detail before deciding
whether to pull again. On error or cancellation the cursor cannot be reused.

When one task polls several cursors, RangeMany calls `request.with_shared_polling()`.
A backend can check `request.shares_task()` to decide whether to run the pull on
another worker. The backend manages resource limits and cleanup. ReduceMany
already schedules reductions independently, so it leaves the hint unset.
The hint never changes the data, sequence or limits.

Custom GetMany handlers should call
`validate_get_many_request(request.view())` before opening a snapshot, then
check its sequence against `min_sequence_number`. Use
`consistency_not_ready_error(required, current)` when the snapshot is behind
to return the standard details and retry hint. Custom RangeMany handlers should
likewise call `validate_range_many_request(request.view())` first, and custom
ReduceMany handlers `validate_reduce_many_request(request.view())`.

## Configure limits and resources

### Put limits and timeouts

Use `AppState::with_ingest_limits` to set validation limits and
`AppState::with_put_config` to configure transport admission, wire size, deadlines,
and observation. Ingest-only services expose the same controls through
`IngestState`. Custom clients must send Connect unary protobuf with identity or
bounded single-frame zstd encoding.

[PutConfig](src/ingest/service.rs) sets the absolute request deadline and upload
idle timeout, both of which default to 30 seconds. The absolute deadline covers
middleware, reception, decoding, backend work, and rejection cleanup. Clients
can override it with the `connect-timeout-ms` header, up to a five-minute ceiling.

The idle timeout includes waiting for HTTP EOF but excludes decoding and backend
processing time. Set it to `None` to rely only on the absolute deadline, and size
both timeouts for the maximum accepted request and the slowest supported link.

### Put admission and memory

The shared `IngestBudget` bounds admitted requests and charged allocations.
Requests with an unknown length reserve the configured wire maximum before
reception. If capacity is unavailable, admission and memory upgrades fail
immediately. Temporary initial-admission failures carry the [admission retry
hint](../proto/README.md#admission-retries), though a transport failure can
prevent its delivery.

Use [`maximum_reception_bytes`](src/ingest/reception.rs) with the enforced
`PutLimits` and largest backend `DecodeBuffers` capacities to estimate reception
memory for one request. Add preparation storage, extra retained chunks, listener
overhead, and storage-engine memory separately. The simulator's native SST staging
and direct `put_batch` calls have separate resource needs and budgets defined
by [its backend configuration](../examples/simulator/src/rocks.rs).

### RangeMany reads

One RangeMany request reads up to 64 cursors at once. A read returns its first
row whatever its byte budget, so one request can hold that many rows of up to
`MAX_VALUE_LEN` each. Change the number with
[QueryState::with_range_many_concurrency](src/connect.rs). Raise it for a
backend whose reads wait on storage, since a request of one-row ranges takes
about its range count divided by this number of reads in a row.

### Reduce memory

The Reduce RPC uses DataFusion aggregation. By default, group state stays in
memory, and unordered aggregation consumes its input before returning results.
To bound that state, use [QueryState::with_runtime_env](src/connect.rs) to supply
a `RuntimeEnv` with a bounded memory pool and spill storage. The pool excludes
backend, transient input, transport, and client buffers.

On a multi-thread tokio runtime, one ReduceMany request runs up to 16 reductions
at once, each in its own task, so it can use up to 16 times the CPU and
group-state memory of one Reduce request. A cap on concurrent requests therefore
no longer caps either. Change the number with
[QueryState::with_reduce_many_concurrency](src/connect.rs). On other runtimes,
and for a request with one range, reductions run one after another on the
request's task.

Input stays outside the pool. Reduce asks for up to 4,096 raw rows per
pull and leaves byte limits to the backend. ReduceMany also sets a 16 MiB
target per active cursor. Both build extracted input batches with a 16 MiB
target. A bounded pool lowers the extracted target and the ReduceMany pull
target to an eighth of the pool divided among the active reductions, when
smaller. Each target allows one oversized item so reads can progress.
Several buffers can coexist.

Page boundaries affect floating-point accumulation. ReduceMany can split
the same rows into different batches than Reduce, so a floating-point
`SUM` or `AVG` can differ between them.

ReduceMany results go out in request order. A frame is sent when it holds 4096
results or groups or about 16 MiB, or when the last range ends, so results that
fit one frame arrive together when the request is done. A client timeout on the
first frame therefore has to cover that whole request.

## Status

`exoware-server` is **ALPHA** software and is not yet recommended for production use.
Developers should expect breaking changes and occasional instability.
