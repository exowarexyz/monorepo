//! The memory that a struct log trace takes. Alone in its process, because it counts what is allocated.

mod common;

use alloy_primitives::{address, Address, B256, U256};
use alloy_rpc_types_eth::TransactionRequest;
use alloy_rpc_types_trace::geth::GethDebugTracingCallOptions;
use common::{builder, call, config, rules, space, Chain};
use exoware_evm::{ExecutionError, Executor, Reader, RpcConfig};
use exoware_sdk::StoreClient;
use serde_json::json;
use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::atomic::{AtomicUsize, Ordering},
};

/// Counts the bytes that are allocated, and the most there were.
struct Counting;

static NOW: AtomicUsize = AtomicUsize::new(0);
static MOST: AtomicUsize = AtomicUsize::new(0);

#[global_allocator]
static ALLOCATOR: Counting = Counting;

// SAFETY: `System` does all the work. The counts do not affect it.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let now = NOW.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
        MOST.fetch_max(now, Ordering::Relaxed);
        // SAFETY: The caller keeps the contract of `alloc`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        NOW.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: The caller keeps the contract of `dealloc`.
        unsafe { System.dealloc(block, layout) }
    }
}

const CODE: Address = address!("0xc0de000000000000000000000000000000000000");
const MIB: usize = 1024 * 1024;

/// For each of 2,000 reads, the struct logger returns all slots read before it: 2,000,000 entries, which
/// take over 100 MiB. The steps themselves fit the limit of 8 MiB. So the trace has to end while the
/// entries are built, whatever limit the caller asks for.
#[tokio::test(flavor = "multi_thread")]
async fn slots_of_a_struct_log_are_bounded() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    let space = space(&StoreClient::new(&url), "chain/");
    chain.write(&space, 4).await;
    let limits = RpcConfig {
        max_response_bytes: 8 * MIB,
        ..config()
    };
    let server = builder(space.clone(), chain.id, limits).build();
    let reader = Reader::from_store(space, chain.id);
    let executor = Executor::new(reader, rules()).with_max_trace_bytes(8 * MIB);
    // Reads as many slots as the input says, one after the other.
    let state = json!({ CODE.to_string(): {"code": "0x5f5b805450600101805f351160015700"} });
    let request = json!({"to": CODE, "data": B256::from(U256::from(2_000))});
    let mut taken = Vec::new();
    let mut traces = Vec::new();
    for mut options in [
        json!({}),
        json!({"limit": 0}),
        json!({"limit": u64::MAX}),
        json!({"tracer": ""}),
        json!({"tracer": "", "limit": 0}),
    ] {
        options["disableStack"] = json!(true);
        options["stateOverrides"] = state.clone();
        let parsed: GethDebugTracingCallOptions = serde_json::from_value(options.clone()).unwrap();
        let of_call: TransactionRequest = serde_json::from_value(request.clone()).unwrap();
        let before = NOW.load(Ordering::Relaxed);
        MOST.store(before, Ordering::Relaxed);
        let params = json!([request, "latest", options]);
        let reply = call(&server, "debug_traceCall", params).await;
        // The code is that of a reply over its limit.
        let refused = reply["error"]["code"] == -32_005;
        taken.push((MOST.load(Ordering::Relaxed) - before) / MIB);
        let trace = executor.trace_call(of_call, 3, parsed).await;
        let refused = refused && matches!(trace, Err(ExecutionError::Execution(_)));
        drop(trace);
        taken.push((MOST.load(Ordering::Relaxed) - before) / MIB);
        traces.push((options, refused));
    }
    // A few times the limit, for the steps, the entries, and the reply.
    assert!(taken.iter().all(|taken| *taken < 48), "MiB: {taken:?}");
    assert!(traces.iter().all(|(_, refused)| *refused), "{traces:?}");
}
