//! Type-safe JSON-RPC method registration, built-in overrides, conditional wrappers, and
//! reusable [`RpcModule`] bundles via [`RpcBuilder`].

use crate::{
    execution::{
        call,
        sim::{CallTx, Outcome, Runner},
        ExecutionRules,
    },
    reader::Reader,
    rpc::{
        error::{RpcError, RpcResult},
        eth,
        methods::{find_builtin_ci, is_reserved_ws, Builtin, RpcMethod},
        params::RpcParams,
        unknown_block, Inner, Payload, Request, RpcConfig, RpcExtensions, RpcServer,
    },
    state::HistoricalDatabase,
    types::{BlockRecord, HeaderRecord},
};
use alloy_eips::BlockId;
use alloy_rpc_types_eth::{state::StateOverride, BlockOverrides, TransactionRequest};
use futures::future::BoxFuture;
use serde::Serialize;
use serde_json::Value;
use std::{collections::HashMap, future::Future, sync::Arc, time::Instant};

pub(crate) type MethodHandler<R, X> =
    Box<dyn Fn(MethodContext<R, X>, Value) -> BoxFuture<'static, RpcResult<Payload>> + Send + Sync>;

pub(crate) struct RegisteredMethod<R: ExecutionRules, X: RpcExtensions> {
    pub(crate) cost: u32,
    pub(crate) handler: MethodHandler<R, X>,
}

/// Request context passed to custom and overridden JSON-RPC method handlers.
///
/// Gives handlers access to the server-configured [`Reader`] (including read timeouts and log
/// limits), concrete chain [`ExecutionRules`], [`RpcExtensions`], consistent block/state
/// resolution, and the server's shared simulation pool.
///
/// A request has one head. The first method here that reads the chain fixes it, and the others
/// answer at it, as does the built-in method that [`Override::Continue`] or [`Override::Rewrite`]
/// delegates to. A block published meanwhile is not visible. Only [`Self::reader`] is outside of
/// this, and `eth_sendRawTransactionSync`, which waits for a later block. Each call of a batch has a
/// head of its own. A context that is kept after its request keeps that head in memory, and the head
/// task of the server running.
///
/// Every method that takes a block fails with `4444` for one before the first available block, like
/// the built-in methods.
pub struct MethodContext<R: ExecutionRules, X: RpcExtensions> {
    inner: Arc<Inner<R, X>>,
    request: Request,
}

impl<R: ExecutionRules, X: RpcExtensions> Clone for MethodContext<R, X> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            request: self.request.clone(),
        }
    }
}

impl<R: ExecutionRules, X: RpcExtensions> std::fmt::Debug for MethodContext<R, X> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MethodContext")
            .field("chain_id", &self.inner.rules.chain_id())
            .field("deadline", &self.request.deadline)
            .finish_non_exhaustive()
    }
}

impl<R: ExecutionRules, X: RpcExtensions> MethodContext<R, X> {
    pub(crate) const fn new(inner: Arc<Inner<R, X>>, request: Request) -> Self {
        Self { inner, request }
    }

    /// Server-configured [`Reader`] (carrying the server's read timeout and log limits).
    ///
    /// Each of its calls finds a head of its own, which may be newer than that of the request. To
    /// read more at the block of the request, use [`Self::state_at`], or pass the reader a number
    /// from [`Self::head`]. The metrics do not count its Store requests for the request.
    pub fn reader(&self) -> &Reader {
        &self.inner.reader
    }

    /// Concrete chain [`ExecutionRules`] instance.
    pub fn rules(&self) -> &R {
        &self.inner.rules
    }

    /// Server [`RpcExtensions`] instance.
    pub fn extensions(&self) -> &X {
        &self.inner.extensions
    }

    /// Active [`RpcConfig`].
    pub fn config(&self) -> &RpcConfig {
        &self.inner.config
    }

    /// Absolute deadline for this JSON-RPC request.
    pub const fn deadline(&self) -> Instant {
        self.request.deadline
    }

    /// Header of the request's head, the latest published block, or `-32000` if no blocks have been
    /// published yet.
    pub async fn head(&self) -> RpcResult<HeaderRecord> {
        let snapshot = self.inner.snapshot(&self.request).await?;
        let snapshot = snapshot.ok_or_else(eth::no_blocks)?;
        Ok(snapshot.head_header().await?)
    }

    /// Resolves `id` (number, tag, or hash) to its published [`BlockRecord`], if present.
    pub async fn block(&self, id: impl Into<BlockId>) -> RpcResult<Option<Arc<BlockRecord>>> {
        let Some(snapshot) = self.inner.snapshot(&self.request).await? else {
            return Ok(None);
        };
        let Some(at) = self.inner.locate(&snapshot, id.into()).await? else {
            return Ok(None);
        };
        Ok(snapshot.block(at).await?.map(Arc::new))
    }

    /// Resolves `id` to `(height, HistoricalDatabase)` using lightweight marker/index lookups
    /// without downloading the full block body.
    pub async fn state_at(&self, id: impl Into<BlockId>) -> RpcResult<(u64, HistoricalDatabase)> {
        self.inner.state_at(&self.request, id.into()).await
    }

    /// Executes a simulated `eth_call` on the server's shared simulation pool, respecting
    /// `max_simulations`, per-client concurrency caps, `gas_cap`, and the request deadline.
    ///
    /// Reads the state like `eth_call`: first what it is known to need, and then, in rounds, all that a
    /// run has missed, each time at once.
    pub async fn call(
        &self,
        request: TransactionRequest,
        block: impl Into<BlockId>,
        state: Option<StateOverride>,
        overrides: Option<Box<BlockOverrides>>,
    ) -> RpcResult<Outcome> {
        let run = |_: &Request, runner: &mut Runner<R>, call: CallTx| {
            Ok(runner.call(&call.build(call.gas())?)?)
        };
        eth::simulate_call(
            &self.inner,
            &self.request,
            request,
            block.into(),
            state,
            overrides,
            run,
        )
        .await
    }

    /// Runs custom simulation logic with a warm [`Runner`] on the server's shared simulation pool,
    /// pinned to `block` (with optional `overrides`).
    ///
    /// `f` may do anything, so it runs once, and is never given a placeholder for a value that is not
    /// in memory. It waits for each such account, slot, and code, which costs one Store request each.
    /// For a single call, [`Self::call`] is faster. It also sets the base fee to zero for a call without
    /// a gas price, like `eth_call`. Here, the base fee is always that of `block` or `overrides`.
    pub async fn simulate<T, F>(
        &self,
        block: impl Into<BlockId>,
        overrides: Option<Box<BlockOverrides>>,
        f: F,
    ) -> RpcResult<T>
    where
        F: FnOnce(&mut Runner<R>) -> RpcResult<T> + Send + 'static,
        T: Send + 'static,
    {
        let (node, block) = (&self.inner, block.into());
        let not_found = || unknown_block(block);
        let snapshot = node.snapshot(&self.request).await?.ok_or_else(not_found)?;
        let at = node.locate(&snapshot, block).await?.ok_or_else(not_found)?;
        let pending = block.is_pending();
        let prepare = Box::pin(async {
            let context = call::open(&snapshot, at, pending, overrides.as_deref(), &node.rules);
            let context = context.await?.ok_or_else(not_found)?;
            Ok((context, overrides))
        });
        let admission = node.admit(&self.request).await?;
        node.simulate(
            &self.request,
            admission,
            prepare,
            |_, (context, overrides), seat| {
                let mut runner = Runner::new(context, seat);
                if let Some(overrides) = &overrides {
                    runner.apply_block_overrides(overrides)?;
                }
                f(&mut runner)
            },
        )
        .await
    }

    pub(crate) fn result<T: Serialize + ?Sized>(&self, value: &T) -> RpcResult<Payload> {
        self.request.result(value)
    }
}

/// Control flow returned by a conditional built-in wrapper registered with [`RpcBuilder::wrap`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Override<P, T> {
    /// Answer the request immediately with a typed result (streamed through the response budget).
    Respond(T),
    /// Delegate to the built-in handler with the original untouched JSON parameters (zero
    /// re-serialization).
    Continue,
    /// Delegate to the built-in handler with rewritten typed parameters.
    Rewrite(P),
}

/// Identifies a JSON-RPC method passed to [`RpcBuilder::method`]: either a typed [`RpcMethod`]
/// descriptor (built-in or custom) or a `&'static str` name for a quick custom method.
pub trait MethodSpec<P, T> {
    /// Wire JSON-RPC method name.
    fn name(&self) -> &'static str;
    /// Default rate-limit weight.
    fn cost(&self) -> u32;
    /// Whether this spec came from a typed [`RpcMethod`] descriptor.
    fn is_typed(&self) -> bool;
}

impl<M: RpcMethod> MethodSpec<M::Params, M::Output> for M {
    fn name(&self) -> &'static str {
        M::NAME
    }

    fn cost(&self) -> u32 {
        M::COST
    }

    fn is_typed(&self) -> bool {
        true
    }
}

impl<P: RpcParams, T: Serialize> MethodSpec<P, T> for &'static str {
    fn name(&self) -> &'static str {
        self
    }

    fn cost(&self) -> u32 {
        1
    }

    fn is_typed(&self) -> bool {
        false
    }
}

/// Reusable bundle of JSON-RPC overrides and/or custom methods registered via [`RpcBuilder::with`].
///
/// Blanket-implemented for any `FnOnce(RpcBuilder<R, X>) -> RpcBuilder<R, X>`, so both plain
/// generic functions and configuration structs can be composed with `.with(...)`.
pub trait RpcModule<R: ExecutionRules, X: RpcExtensions> {
    /// Registers this module's methods and wrappers onto `builder`.
    fn register(self, builder: RpcBuilder<R, X>) -> RpcBuilder<R, X>;
}

impl<R, X, F> RpcModule<R, X> for F
where
    R: ExecutionRules,
    X: RpcExtensions,
    F: FnOnce(RpcBuilder<R, X>) -> RpcBuilder<R, X>,
{
    fn register(self, builder: RpcBuilder<R, X>) -> RpcBuilder<R, X> {
        self(builder)
    }
}

/// Builder for configuring optional built-in JSON-RPC overrides and custom methods before
/// freezing an [`RpcServer`].
///
/// Simple deployments that do not override or add methods can call [`RpcServer::new`] or
/// [`RpcServer::with_extensions`] directly without using this builder.
pub struct RpcBuilder<R: ExecutionRules, X: RpcExtensions> {
    reader: Reader,
    rules: R,
    extensions: X,
    config: RpcConfig,
    methods: HashMap<&'static str, RegisteredMethod<R, X>>,
}

impl<R: ExecutionRules, X: RpcExtensions> std::fmt::Debug for RpcBuilder<R, X> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RpcBuilder")
            .field("chain_id", &self.rules.chain_id())
            .field("registered_methods", &self.methods.len())
            .finish_non_exhaustive()
    }
}

impl<R: ExecutionRules, X: RpcExtensions> RpcBuilder<R, X> {
    /// Creates a new builder over `reader`, `rules`, `extensions`, and `config`.
    ///
    /// # Panics
    ///
    /// Panics if `reader.chain().chain_id != rules.chain_id()`.
    #[track_caller]
    pub fn new(reader: Reader, rules: R, extensions: X, config: RpcConfig) -> Self {
        assert_eq!(
            reader.chain().chain_id,
            rules.chain_id(),
            "Reader chain_id ({}) does not match ExecutionRules chain_id ({})",
            reader.chain().chain_id,
            rules.chain_id()
        );
        Self {
            reader,
            rules,
            extensions,
            config,
            methods: HashMap::new(),
        }
    }

    #[track_caller]
    fn insert(&mut self, name: &'static str, cost: u32, handler: MethodHandler<R, X>) {
        assert!(!name.is_empty(), "JSON-RPC method name must not be empty");
        // The name is a label of the metrics, whose encoder does not escape it.
        assert!(
            !name.contains(|c: char| c == '"' || c == '\\' || c.is_control()),
            "{name:?}: a JSON-RPC method name must not have quotes, backslashes, or control characters"
        );
        assert!(
            !is_reserved_ws(name),
            "{name}: eth_subscribe and eth_unsubscribe are reserved WebSocket lifecycle methods"
        );
        assert!(
            self.methods
                .insert(name, RegisteredMethod { cost, handler })
                .is_none(),
            "JSON-RPC method {name} is already registered"
        );
    }

    /// Registers a handler for `spec`: either a typed [`RpcMethod`] descriptor (a built-in in
    /// [`crate::rpc::methods`] to replace it, or a custom `impl RpcMethod`) or a `&'static str`
    /// name for a new custom method.
    ///
    /// Parameter parsing errors automatically return JSON-RPC `-32602`, and typed return values
    /// stream directly through the server's response byte budget.
    ///
    /// # Panics
    ///
    /// Panics if:
    /// - `spec` is a `&'static str` matching any built-in method name (case-insensitively) — use
    ///   its typed descriptor in [`crate::rpc::methods`] instead
    /// - `spec` targets `eth_subscribe` or `eth_unsubscribe`
    /// - the name is empty, or has a quote, a backslash, or a control character
    /// - the method is already registered on this builder
    #[must_use]
    #[track_caller]
    pub fn method<S, P, T, F, Fut>(mut self, spec: S, handler: F) -> Self
    where
        S: MethodSpec<P, T>,
        P: RpcParams,
        T: Serialize + Send + 'static,
        F: Fn(MethodContext<R, X>, P) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = RpcResult<T>> + Send + 'static,
    {
        let name = spec.name();
        if !spec.is_typed() {
            if let Some(known) = find_builtin_ci(name) {
                panic!(
                    "{name}: built-in {known} can only be overridden through its `rpc::methods::` descriptor"
                );
            }
        }
        let handler = Arc::new(handler);
        self.insert(
            name,
            spec.cost(),
            Box::new(move |ctx, raw| {
                let handler = Arc::clone(&handler);
                Box::pin(async move {
                    let params = P::parse(&raw)?;
                    drop(raw);
                    let out = handler(ctx.clone(), params).await?;
                    ctx.result(&out)
                })
            }),
        );
        self
    }

    /// Conditionally intercepts a built-in method (`M: Builtin`) with typed parameters and
    /// return value: return [`Override::Respond`] to answer directly, [`Override::Continue`] to
    /// delegate to the built-in with the original request untouched, or [`Override::Rewrite`] to
    /// delegate with modified typed parameters.
    ///
    /// # Panics
    ///
    /// Panics if `M::NAME` is already registered on this builder.
    #[must_use]
    #[track_caller]
    pub fn wrap<M, F, Fut>(mut self, _method: M, handler: F) -> Self
    where
        M: Builtin,
        F: Fn(MethodContext<R, X>, M::Params) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = RpcResult<Override<M::Params, M::Output>>> + Send + 'static,
    {
        let handler = Arc::new(handler);
        self.insert(
            M::NAME,
            M::COST,
            Box::new(move |ctx, raw| {
                let handler = Arc::clone(&handler);
                Box::pin(async move {
                    let params = M::Params::parse(&raw)?;
                    match handler(ctx.clone(), params).await? {
                        Override::Respond(out) => ctx.result(&out),
                        Override::Continue => {
                            eth::call(&ctx.inner, &ctx.request, M::NAME, raw).await
                        }
                        Override::Rewrite(rewritten) => {
                            let encoded =
                                serde_json::to_value(&rewritten).map_err(RpcError::internal)?;
                            eth::call(&ctx.inner, &ctx.request, M::NAME, encoded).await
                        }
                    }
                })
            }),
        );
        self
    }

    /// Sets the rate-limit cost weight for a previously registered method.
    ///
    /// # Panics
    ///
    /// Panics if `name` has not been registered on this builder.
    #[must_use]
    #[track_caller]
    pub fn method_cost(mut self, name: &'static str, cost: u32) -> Self {
        let entry = self
            .methods
            .get_mut(name)
            .unwrap_or_else(|| panic!("cannot set cost for unregistered method {name}"));
        entry.cost = cost;
        self
    }

    /// Applies a reusable [`RpcModule`] (or closure `FnOnce(RpcBuilder<R, X>) -> RpcBuilder<R, X>`).
    #[must_use]
    pub fn with(self, module: impl RpcModule<R, X>) -> Self {
        module.register(self)
    }

    /// Finalizes the builder into an immutable [`RpcServer`].
    ///
    /// # Panics
    ///
    /// Panics if the response limit cannot fit a refusal with a null ID, or either
    /// `max_simulations` or `max_simulations_per_client` is zero.
    pub fn build(self) -> RpcServer<R, X> {
        let inner = Inner::with_methods(
            self.reader,
            self.rules,
            self.extensions,
            self.config,
            self.methods,
        );
        RpcServer {
            inner: Arc::new(inner),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{rpc::tests::server, StandardEvmRules};

    /// The names of methods are labels of the metrics.
    #[tokio::test]
    async fn names_that_break_a_label_are_refused() {
        let server = server(RpcConfig::default());
        let register = |name: &'static str| {
            let reader = server.reader().clone();
            let rules = StandardEvmRules::clone(&server.inner.rules);
            let config = RpcConfig::default();
            let builder = RpcBuilder::new(reader, rules, crate::ReadOnlyExtensions, config);
            let register = move || {
                let _ = builder.method(name, |_, ()| async { Ok(1) });
            };
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(register))
        };
        for name in ["", "my_\"quote", "my_\\slash", "my_\nline", "my_\u{7f}"] {
            assert!(register(name).is_err(), "{name:?}");
        }
        assert!(register("my_method.v2").is_ok());
    }
}
