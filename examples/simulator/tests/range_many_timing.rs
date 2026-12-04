//! Timing for RangeMany requests of one-row ranges through the simulator. Ignored by default.
//! Run with `cargo test --release -p exoware-simulator --test range_many_timing -- --ignored
//! --nocapture` and compare the printed times across commits.

use bytes::Bytes;
use exoware_sdk::{PrefixedStoreClient, RangeManyRange, RangeMode, RetryConfig, StoreClient};
use std::time::Instant;

/// Keys written before timing.
const KEYS: u32 = 65_536;
/// Ranges per request, each one key long.
const RANGES: u32 = 4_096;
/// Requests in flight together in the loaded measurement.
const CONCURRENT: usize = 64;

/// The key at `index`.
fn key(index: u32) -> Bytes {
    Bytes::from(format!("key-{index:08}"))
}

/// Sends one RangeMany request for `ranges` and checks that each range returned its row.
async fn request(client: PrefixedStoreClient, ranges: Vec<RangeManyRange>) {
    let session = client.create_session();
    let rows = session
        .range_many(&ranges, 256)
        .await
        .expect("range_many")
        .collect()
        .await
        .expect("collect");
    assert_eq!(rows.len(), ranges.len());
    assert!(rows.iter().all(|rows| rows.len() == 1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "timing, run by hand"]
async fn range_many_one_row_ranges() {
    let (_task, url) = exoware_simulator::open_temp().await.expect("open_temp");
    let client = StoreClient::builder()
        .url(&url)
        .retry_config(RetryConfig::disabled())
        .build()
        .expect("build client")
        .unprefixed();
    let value = vec![7u8; 120];
    for chunk in 0..KEYS / 1024 {
        let keys: Vec<_> = (0..1024).map(|i| key(chunk * 1024 + i)).collect();
        let kvs: Vec<_> = keys.iter().map(|k| (k, value.as_slice())).collect();
        client.ingest().put_many(&kvs).await.expect("put");
    }
    // Every 16th key, read backwards with a limit of one, as a client looking up many keys does.
    let ranges: Vec<_> = (0..RANGES)
        .map(|i| RangeManyRange {
            start: key(i * 16),
            end: key(i * 16),
            limit: 1,
            mode: RangeMode::Reverse,
        })
        .collect();
    for _ in 0..3 {
        request(client.clone(), ranges.clone()).await;
    }

    let started = Instant::now();
    for _ in 0..20 {
        request(client.clone(), ranges.clone()).await;
    }
    let one_at_a_time = started.elapsed().as_secs_f64() * 1e3 / 20.0;

    let started = Instant::now();
    let requests: Vec<_> = (0..CONCURRENT)
        .map(|_| tokio::spawn(request(client.clone(), ranges.clone())))
        .collect();
    for request in requests {
        request.await.expect("request task");
    }
    let loaded = started.elapsed().as_secs_f64() * 1e3 / CONCURRENT as f64;

    println!(
        "one request at a time: {one_at_a_time:.2} ms per request; \
         {CONCURRENT} at once: {loaded:.2} ms of wall time per request"
    );
}
