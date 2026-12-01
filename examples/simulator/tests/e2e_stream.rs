use bytes::Bytes;
use exoware_sdk::{
    keys::{Key, Prefix},
    kv_codec::Utf8,
    retention::RetentionPolicy,
    selector::Selector,
    stream_filter::StreamFilter,
    PrefixedStoreClient, RetryConfig, StoreClient,
};
use std::{num::NonZeroU64, time::Duration};

/// Spawns a local simulator and returns a client for it.
async fn spawn_client() -> PrefixedStoreClient {
    let (_task, url) = exoware_simulator::open_temp().await.expect("open_temp");
    let client = StoreClient::builder()
        .url(&url)
        .retry_config(RetryConfig::disabled())
        .build()
        .expect("build client");
    client.unprefixed()
}

fn key(family: u8, payload: &[u8]) -> Key {
    Prefix::from_byte(family).encode(payload).expect("encode")
}

fn filter(family: u8) -> StreamFilter {
    StreamFilter {
        selectors: vec![Selector {
            prefix: Bytes::from(vec![family]),
            payload_regex: Utf8::from("(?s).*"),
        }],
        value_filters: vec![],
    }
}

async fn next_with_timeout(
    sub: &mut exoware_sdk::StreamSubscription,
    ms: u64,
) -> Option<exoware_sdk::StoreBatch> {
    tokio::time::timeout(Duration::from_millis(ms), sub.next())
        .await
        .ok()
        .and_then(|r| r.expect("stream error"))
}

// ---------- live subscribe ----------

#[tokio::test]
async fn live_subscribe_delivers_matching_entries() {
    let client = spawn_client().await;
    let mut sub = client
        .stream()
        .subscribe(filter(1), None)
        .await
        .expect("subscribe");

    // Give the subscription time to register on the server before we publish.
    tokio::time::sleep(Duration::from_millis(50)).await;

    let k = key(1, b"hello");
    let seq = client.ingest().put(&k, b"world").await.expect("put");

    let frame = next_with_timeout(&mut sub, 1_000)
        .await
        .expect("should receive a frame");
    assert_eq!(frame.sequence_number, seq);
    assert_eq!(frame.entries.len(), 1);
    assert_eq!(frame.entries[0].key.as_ref(), k.as_ref());
    assert_eq!(frame.entries[0].value.as_ref(), b"world");
}

#[tokio::test]
async fn non_matching_put_yields_no_frame() {
    let client = spawn_client().await;
    let mut sub = client
        .stream()
        .subscribe(filter(1), None)
        .await
        .expect("subscribe");
    tokio::time::sleep(Duration::from_millis(50)).await;

    client
        .ingest()
        .put(&key(2, b"miss"), b"v")
        .await
        .expect("put");

    assert!(
        next_with_timeout(&mut sub, 200).await.is_none(),
        "should NOT receive a frame"
    );
}

#[tokio::test]
async fn multiple_selectors_delivered_once_per_put() {
    let client = spawn_client().await;
    let f = StreamFilter {
        selectors: vec![
            Selector {
                prefix: Bytes::from(vec![1]),
                payload_regex: Utf8::from("(?s).*"),
            },
            Selector {
                prefix: Bytes::from(vec![2]),
                payload_regex: Utf8::from("(?s).*"),
            },
        ],
        value_filters: vec![],
    };
    let mut sub = client.stream().subscribe(f, None).await.expect("subscribe");
    tokio::time::sleep(Duration::from_millis(50)).await;

    let ka = key(1, b"a");
    let kb = key(2, b"b");
    client
        .ingest()
        .put_many(&[(&ka, b"1"), (&kb, b"2")])
        .await
        .expect("put");

    let frame = next_with_timeout(&mut sub, 1_000)
        .await
        .expect("frame received");
    assert_eq!(frame.entries.len(), 2);
    // Both families deliver in one frame (one PUT → one frame, atomic).
    let keys: Vec<&[u8]> = frame.entries.iter().map(|e| e.key.as_ref()).collect();
    assert!(keys.contains(&ka.as_ref()));
    assert!(keys.contains(&kb.as_ref()));
}

#[tokio::test]
async fn two_puts_yield_two_distinct_frames() {
    let client = spawn_client().await;
    let mut sub = client
        .stream()
        .subscribe(filter(1), None)
        .await
        .expect("subscribe");
    tokio::time::sleep(Duration::from_millis(50)).await;

    let seq1 = client
        .ingest()
        .put(&key(1, b"a"), b"1")
        .await
        .expect("put1");
    let seq2 = client
        .ingest()
        .put(&key(1, b"b"), b"2")
        .await
        .expect("put2");

    let f1 = next_with_timeout(&mut sub, 1_000).await.expect("frame 1");
    let f2 = next_with_timeout(&mut sub, 1_000).await.expect("frame 2");
    assert_eq!(f1.sequence_number, seq1);
    assert_eq!(f2.sequence_number, seq2);
    assert!(f2.sequence_number > f1.sequence_number);
}

// ---------- replay via since_sequence_number ----------

#[tokio::test]
async fn replay_since_delivers_retained_batches_then_live() {
    let client = spawn_client().await;
    let mut seen_seqs = Vec::new();
    for i in 0..5u8 {
        let seq = client
            .ingest()
            .put(&key(1, &[b'a' + i]), &[b'v', i])
            .await
            .expect("put");
        seen_seqs.push(seq);
    }

    // Subscribe from seq 3 → should replay 3, 4, 5 then continue live.
    let start = seen_seqs[2];
    let mut sub = client
        .stream()
        .subscribe(filter(1), Some(start))
        .await
        .expect("subscribe");

    // Expect replay frames for seq 3, 4, 5 in order.
    let mut replayed = Vec::new();
    for _ in 0..3 {
        let frame = next_with_timeout(&mut sub, 1_000)
            .await
            .expect("replay frame");
        replayed.push(frame.sequence_number);
    }
    assert_eq!(replayed, vec![seen_seqs[2], seen_seqs[3], seen_seqs[4]]);

    // Now live: a new PUT should arrive with its actual seq.
    let live_seq = client
        .ingest()
        .put(&key(1, b"live"), b"hot")
        .await
        .expect("put live");
    let live = next_with_timeout(&mut sub, 1_000)
        .await
        .expect("live frame");
    assert_eq!(live.sequence_number, live_seq);
    assert!(live.sequence_number > seen_seqs[4]);
}

#[tokio::test]
async fn replay_past_end_starts_at_the_cursor() {
    let client = spawn_client().await;
    let current = client
        .ingest()
        .put(&key(1, b"seed"), b"v")
        .await
        .expect("put");

    let mut sub = client
        .stream()
        .subscribe(filter(1), Some(current + 2))
        .await
        .expect("subscribe");

    // The batch between the frontier and the cursor matches the filter but
    // sits below the cursor, so it is not delivered.
    let skipped_seq = client
        .ingest()
        .put(&key(1, b"skipped"), b"s")
        .await
        .expect("put skipped");
    let live_seq = client
        .ingest()
        .put(&key(1, b"next"), b"n")
        .await
        .expect("put next");
    assert_eq!(skipped_seq, current + 1);
    assert_eq!(live_seq, current + 2);

    let frame = next_with_timeout(&mut sub, 1_000)
        .await
        .expect("live frame");
    assert_eq!(frame.sequence_number, live_seq);
}

#[tokio::test]
async fn clear_retention_removes_the_rule() {
    let client = spawn_client().await;
    for i in 0..4u8 {
        client
            .ingest()
            .put(&key(1, &[i]), &[b'v', i])
            .await
            .expect("put");
    }
    let oldest = client
        .retention()
        .set_retention(RetentionPolicy::KeepLatest {
            count: NonZeroU64::new(2).unwrap(),
        })
        .await
        .expect("set_retention keep_latest");
    assert_eq!(oldest, Some(3));
    let oldest = client
        .retention()
        .clear_retention()
        .await
        .expect("clear_retention");
    assert_eq!(oldest, Some(3));

    for i in 4..8u8 {
        client
            .ingest()
            .put(&key(1, &[i]), &[b'v', i])
            .await
            .expect("put");
    }
    assert!(client
        .stream()
        .get_batch(3)
        .await
        .expect("get_batch")
        .is_some());
}

#[tokio::test]
async fn replay_miss_after_retention_returns_batch_evicted() {
    let client = spawn_client().await;
    for i in 0..20u8 {
        client
            .ingest()
            .put(&key(1, &[i]), &[b'v', i])
            .await
            .expect("put");
    }
    // Install a keep-last-10 retention rule via the retention service; one synchronous
    // enforcement reports 11 as the oldest retained sequence.
    let oldest = client
        .retention()
        .set_retention(RetentionPolicy::KeepLatest {
            count: NonZeroU64::new(10).unwrap(),
        })
        .await
        .expect("set_retention keep_latest");
    assert_eq!(oldest, Some(11));

    // Subscribing from seq 1 should fail with BATCH_EVICTED. The error may
    // surface either on the subscribe call itself or on the first next()
    // depending on whether the transport has flushed headers before the
    // server-side error returns.
    let err_msg = match client.stream().subscribe(filter(1), Some(1)).await {
        Err(err) => format!("{err:?}"),
        Ok(mut sub) => format!("{:?}", sub.next().await.expect_err("stream should error")),
    };
    assert!(
        err_msg.contains("out_of_range")
            || err_msg.contains("OutOfRange")
            || err_msg.contains("BATCH_EVICTED")
            || err_msg.contains("evicted"),
        "unexpected error: {err_msg}"
    );
}

// ---------- GetBatch ----------

#[tokio::test]
async fn get_batch_returns_whole_batch_unfiltered() {
    let client = spawn_client().await;
    let ka = key(1, b"a");
    let kb = key(2, b"b");
    let seq = client
        .ingest()
        .put_many(&[(&ka, b"1"), (&kb, b"2")])
        .await
        .expect("put");

    let got = client
        .stream()
        .get_batch(seq)
        .await
        .expect("get_batch")
        .expect("some");
    assert_eq!(got.sequence_number, seq);
    assert_eq!(got.entries.len(), 2);
    // Order must match write order.
    assert_eq!(got.entries[0].key.as_ref(), ka.as_ref());
    assert_eq!(got.entries[0].value.as_ref(), b"1");
    assert_eq!(got.entries[1].key.as_ref(), kb.as_ref());
    assert_eq!(got.entries[1].value.as_ref(), b"2");
}

#[tokio::test]
async fn get_batch_missing_seq_returns_none() {
    let client = spawn_client().await;
    client.ingest().put(&key(1, b"a"), b"1").await.expect("put");
    let got = client
        .stream()
        .get_batch(10_000)
        .await
        .expect("get_batch should not error");
    assert!(got.is_none());
}

#[tokio::test]
async fn get_batch_after_drop_all_returns_none() {
    let client = spawn_client().await;
    let seq = client.ingest().put(&key(1, b"a"), b"1").await.expect("put");
    // drop_all evicts up to the live frontier, so nothing is retained.
    let oldest = client
        .retention()
        .set_retention(RetentionPolicy::DropAll)
        .await
        .expect("set_retention drop_all");
    assert_eq!(oldest, None);

    let got = client.stream().get_batch(seq).await.expect("get_batch");
    assert!(got.is_none(), "evicted batch should return None");
}

#[tokio::test]
async fn get_batch_after_keep_latest_evicts_old_but_keeps_new() {
    let client = spawn_client().await;
    let mut seqs = Vec::new();
    for i in 0..20u8 {
        let s = client
            .ingest()
            .put(&key(1, &[i]), &[b'v', i])
            .await
            .expect("put");
        seqs.push(s);
    }
    let oldest = client
        .retention()
        .set_retention(RetentionPolicy::KeepLatest {
            count: NonZeroU64::new(10).unwrap(),
        })
        .await
        .expect("set_retention keep_latest");
    assert_eq!(oldest, Some(*seqs.last().unwrap() - 9));

    // Earliest seq should be evicted.
    assert!(client
        .stream()
        .get_batch(seqs[0])
        .await
        .expect("get")
        .is_none());
    // Latest seq should survive.
    let last = client
        .stream()
        .get_batch(*seqs.last().unwrap())
        .await
        .expect("get last")
        .expect("some");
    assert_eq!(last.sequence_number, *seqs.last().unwrap());
    assert_eq!(last.entries.len(), 1);
    assert_eq!(last.entries[0].value.as_ref(), &[b'v', 19]);
}

// ---------- slow subscriber is dropped without blocking ingest ----------

#[tokio::test]
async fn slow_subscriber_drops_without_blocking_ingest() {
    let client = spawn_client().await;
    // Open subscription but never drain it. Internal cap = 256 frames.
    let _sub = client
        .stream()
        .subscribe(filter(1), None)
        .await
        .expect("subscribe");
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Flood enough matching PUTs to exceed the subscriber channel.
    // Ingest latency must stay bounded: if the subscriber ever blocked
    // ingest, this loop would hang.
    let started = std::time::Instant::now();
    for i in 0..512u16 {
        let k = key(1, &i.to_be_bytes());
        client.ingest().put(&k, b"x").await.expect("put");
    }
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(30),
        "ingest should not stall on slow subscriber (took {elapsed:?})"
    );
    // Small verification that the store actually still serves reads.
    let last = Bytes::copy_from_slice(
        client
            .query()
            .get(&key(1, &511u16.to_be_bytes()))
            .await
            .expect("get")
            .expect("some")
            .as_ref(),
    );
    assert_eq!(last.as_ref(), b"x");
}

#[tokio::test]
async fn value_filter_restricts_to_matching_values() {
    use exoware_sdk::stream_filter::Filter;
    let client = spawn_client().await;
    let f = StreamFilter {
        selectors: vec![Selector {
            prefix: Bytes::from(vec![1]),
            payload_regex: Utf8::from("(?s).*"),
        }],
        value_filters: vec![Filter::Regex("^keep.*$".into())],
    };
    let mut sub = client.stream().subscribe(f, None).await.expect("subscribe");
    tokio::time::sleep(Duration::from_millis(50)).await;

    let ka = key(1, b"a");
    let kb = key(1, b"b");
    client
        .ingest()
        .put_many(&[(&ka, b"keep-alpha"), (&kb, b"drop-beta")])
        .await
        .expect("put");

    let frame = next_with_timeout(&mut sub, 1_000)
        .await
        .expect("should receive a frame");
    assert_eq!(frame.entries.len(), 1);
    assert_eq!(frame.entries[0].key.as_ref(), ka.as_ref());
    assert_eq!(frame.entries[0].value.as_ref(), b"keep-alpha");
}
