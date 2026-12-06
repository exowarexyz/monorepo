use bytes::Bytes;
use commonware_codec::Encode;
use connectrpc::client::ClientConfig;
use exoware_sdk::{
    common::Selector as ProtoSelector,
    connect_compression_registry,
    keys::{Key, Prefix},
    kv_codec::{KvExpr, KvFieldKind, KvFieldRef, KvReducedValue, StoredRow, StoredValue},
    prune::{
        policy_retain, KeysScope as ProtoKeysScope, Policy, PolicyGroupBy, PolicyOrderBy,
        PolicyOrderEncoding, PolicyRetain, PruneRequest, RetainGreaterThan, RetainKeepLatest,
        ServiceClient as PruneServiceClient,
    },
    prune_policy,
    selector::Selector as DomainSelector,
    PreferZstdHttpClient, PrefixedStoreClient, RangeManyRange, RangeMode, RangeReduceOp,
    RangeReduceParams, RangeReducerSpec, ReduceManyRange, RetryConfig, StoreClient, StoreKeyPrefix,
};
use exoware_simulator::RocksStore;
use futures::StreamExt;

/// Spawns a local simulator and returns a client for it plus the base URL.
async fn spawn_client() -> (PrefixedStoreClient, String) {
    let (client, url, _store) = spawn_client_with_store().await;
    (client, url)
}

/// Spawns a local simulator and returns a client for it, the base URL, and the store behind it.
async fn spawn_client_with_store() -> (PrefixedStoreClient, String, RocksStore) {
    let (_task, url, store) = exoware_simulator::open_temp_with_store()
        .await
        .expect("open_temp_with_store");
    let client = StoreClient::builder()
        .url(&url)
        .retry_config(RetryConfig::disabled())
        .build()
        .expect("build client");
    (client.unprefixed(), url, store)
}

/// Compacts the store's state. A prune reply does not promise that the rows its policies remove
/// are gone, so the prune tests compact before they read.
async fn compact_state(store: &RocksStore) {
    let store = store.clone();
    tokio::task::spawn_blocking(move || store.compact_state())
        .await
        .expect("compact state");
}

fn key(b: &[u8]) -> Key {
    Bytes::copy_from_slice(b)
}

// -- put + get --

#[tokio::test]
async fn put_and_get_round_trip() {
    let (client, _url) = spawn_client().await;
    let k = key(b"hello");
    let v = b"world";
    let seq = client.ingest().put(&k, v).await.expect("put");
    assert!(seq > 0);

    let got = client.query().get(&k).await.expect("get");
    assert_eq!(got.as_deref(), Some(v.as_slice()));
}

#[tokio::test]
async fn generated_zstd_put_uses_the_shared_streaming_path() {
    use exoware_sdk::{
        common::Entry,
        ingest::{PutRequest, ServiceClient},
    };

    let (client, url) = spawn_client().await;
    let key = key(b"compressed-put");
    let value = Bytes::from(vec![b'x'; 64 * 1024]);
    let config = ClientConfig::new(url.parse().unwrap())
        .with_compression(connect_compression_registry())
        .compress_requests("zstd");
    let ingest = ServiceClient::new(PreferZstdHttpClient::plaintext(), config);
    let response = ingest
        .put(PutRequest {
            kvs: vec![Entry {
                key: key.to_vec(),
                value: value.clone(),
                ..Default::default()
            }],
            ..Default::default()
        })
        .await
        .expect("compressed Put");
    let stored = client
        .query()
        .get_with_min_sequence_number(&key, response.view().sequence_number)
        .await
        .expect("read compressed Put");
    assert_eq!(stored.as_deref(), Some(value.as_ref()));
}

#[tokio::test]
async fn get_missing_key_returns_none() {
    let (client, _url) = spawn_client().await;
    let got = client.query().get(&key(b"nope")).await.expect("get");
    assert!(got.is_none());
}

#[tokio::test]
async fn put_overwrites_value() {
    let (client, _url) = spawn_client().await;
    let k = key(b"k");
    client.ingest().put(&k, b"v1").await.expect("put1");
    let seq2 = client.ingest().put(&k, b"v2").await.expect("put2");
    let got = client
        .query()
        .get_with_min_sequence_number(&k, seq2)
        .await
        .expect("get");
    assert_eq!(got.as_deref(), Some(b"v2".as_slice()));
}

// -- response compression --

/// Asserts that a unary Get and a streaming GetMany through `query` both come back in
/// `encoding` and decode to `value`.
async fn assert_responses_in<T>(
    query: &exoware_sdk::query::ServiceClient<T>,
    key: &Key,
    value: &[u8],
    sequence: u64,
    encoding: &str,
) where
    T: connectrpc::client::ClientTransport,
    T::ResponseBody: Unpin,
    <T::ResponseBody as connectrpc::http_body::Body>::Error: std::fmt::Display,
{
    use exoware_sdk::query::{GetManyRequest, GetRequest};

    let response = query
        .get(GetRequest {
            key: key.to_vec(),
            min_sequence_number: Some(sequence),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(response.headers()[http::header::CONTENT_ENCODING], encoding);
    assert_eq!(response.view().value, Some(value));

    let mut stream = query
        .get_many(GetManyRequest {
            keys: vec![key.to_vec()],
            min_sequence_number: Some(sequence),
            batch_size: 1,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        stream.headers()[connectrpc::Protocol::Connect.content_encoding_header()],
        encoding,
    );
    let frame = stream.message().await.unwrap().unwrap();
    let entries = &frame.view().results;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].key, key.as_ref());
    assert_eq!(entries[0].value, Some(value));
    assert!(stream.message().await.unwrap().is_none());
}

#[tokio::test]
async fn responses_use_zstd_only_when_the_client_accepts_it() {
    use connectrpc::{
        client::HttpClient,
        compression::{CompressionRegistry, GzipProvider},
    };
    use exoware_sdk::query::ServiceClient;

    let (client, url) = spawn_client().await;
    let key = key(b"compressed");
    let value = vec![b'x'; 4096];
    let sequence = client.ingest().put(&key, &value).await.unwrap();
    let config = |registry: CompressionRegistry| {
        ClientConfig::new(url.parse().unwrap()).with_compression(registry)
    };
    // A plain connectrpc client lists gzip before zstd, as browsers do, so zstd comes from
    // the server's PreferZstdLayer. PreferZstdHttpClient must not add zstd to a gzip-only list.
    for (registry, encoding) in [
        (connect_compression_registry(), "zstd"),
        (
            CompressionRegistry::new().register(GzipProvider::default()),
            "gzip",
        ),
    ] {
        let plain = ServiceClient::new(HttpClient::plaintext(), config(registry.clone()));
        assert_responses_in(&plain, &key, &value, sequence, encoding).await;
        let sdk = ServiceClient::new(PreferZstdHttpClient::plaintext(), config(registry));
        assert_responses_in(&sdk, &key, &value, sequence, encoding).await;
    }
}

// -- get_many --

#[tokio::test]
async fn get_many_returns_found_and_missing() {
    let (client, _url) = spawn_client().await;
    let ka = key(b"a");
    let kb = key(b"b");
    let kc = key(b"c");
    client
        .ingest()
        .put_many(&[(&ka, b"1"), (&kc, b"3")])
        .await
        .expect("put");

    let stream = client
        .query()
        .get_many(&[&ka, &kb, &kc], std::num::NonZeroUsize::new(100).unwrap())
        .await
        .expect("get_many");
    let map = stream.collect().await.expect("collect");
    assert_eq!(map.get(&ka).map(|v| v.as_ref()), Some(b"1".as_slice()));
    assert!(!map.contains_key(&kb));
    assert_eq!(map.get(&kc).map(|v| v.as_ref()), Some(b"3".as_slice()));
}

// -- range --

#[tokio::test]
async fn range_forward() {
    let (client, _url) = spawn_client().await;
    let ka = key(b"ra");
    let kb = key(b"rb");
    let kc = key(b"rc");
    client
        .ingest()
        .put_many(&[(&ka, b"1"), (&kb, b"2"), (&kc, b"3")])
        .await
        .expect("put");

    let rows = client
        .query()
        .range(&key(b"ra"), &key(b"rc"), 100)
        .await
        .expect("range");
    let keys: Vec<&[u8]> = rows.iter().map(|(k, _)| k.as_ref()).collect();
    assert_eq!(keys, vec![b"ra".as_slice(), b"rb", b"rc"]);
}

#[tokio::test]
async fn range_reverse() {
    let (client, _url) = spawn_client().await;
    let ka = key(b"sa");
    let kb = key(b"sb");
    let kc = key(b"sc");
    client
        .ingest()
        .put_many(&[(&ka, b"1"), (&kb, b"2"), (&kc, b"3")])
        .await
        .expect("put");

    let rows = client
        .query()
        .range_with_mode(&key(b"sa"), &key(b"sc"), 100, RangeMode::Reverse)
        .await
        .expect("range_reverse");
    let keys: Vec<&[u8]> = rows.iter().map(|(k, _)| k.as_ref()).collect();
    assert_eq!(keys, vec![b"sc".as_slice(), b"sb", b"sa"]);
}

#[tokio::test]
async fn range_with_limit() {
    let (client, _url) = spawn_client().await;
    let ka = key(b"la");
    let kb = key(b"lb");
    let kc = key(b"lc");
    client
        .ingest()
        .put_many(&[(&ka, b"1"), (&kb, b"2"), (&kc, b"3")])
        .await
        .expect("put");

    let rows = client
        .query()
        .range(&key(b"la"), &key(b"lc"), 2)
        .await
        .expect("range");
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].0.as_ref(), b"la");
    assert_eq!(rows[1].0.as_ref(), b"lb");
}

#[tokio::test]
async fn range_empty_result() {
    let (client, _url) = spawn_client().await;
    let rows = client
        .query()
        .range(&key(b"zzz_no"), &key(b"zzz_nz"), 100)
        .await
        .expect("range");
    assert!(rows.is_empty());
}

// -- range_many --

#[tokio::test]
async fn range_many_reads_each_range_through_a_prefix() {
    let (_task, url) = exoware_simulator::open_temp().await.expect("open_temp");
    let store = StoreClient::builder()
        .url(&url)
        .retry_config(RetryConfig::disabled())
        .build()
        .expect("build client");
    let client = store.prefixed(StoreKeyPrefix::new("ns/").expect("prefix"));
    let outside = store.unprefixed();
    outside
        .ingest()
        .put(&key(b"zz"), b"outside")
        .await
        .expect("put outside the prefix");
    let sequence = client
        .ingest()
        .put_many(&[
            (&key(b"a"), b"1"),
            (&key(b"b"), b"2"),
            (&key(b"c"), b"3"),
            (&key(b"d"), b"4"),
        ])
        .await
        .expect("put");

    let range = |start: &[u8], end: &[u8], limit: usize, mode: RangeMode| RangeManyRange {
        start: key(start),
        end: key(end),
        limit,
        mode,
    };
    let session = client.create_session();
    let ranges = session
        .range_many(
            &[
                range(b"a", b"c", usize::MAX, RangeMode::Forward),
                range(b"a", b"d", 1, RangeMode::Reverse),
                range(b"x", b"y", usize::MAX, RangeMode::Forward),
                // An empty end stays inside the prefix.
                range(b"c", b"", usize::MAX, RangeMode::Forward),
            ],
            std::num::NonZeroUsize::new(2).unwrap(),
        )
        .await
        .expect("range_many")
        .collect()
        .await
        .expect("collect");
    let keys = |rows: &[(Key, Bytes)]| rows.iter().map(|(k, _)| k.to_vec()).collect::<Vec<_>>();
    assert_eq!(
        keys(&ranges[0]),
        [b"a".to_vec(), b"b".to_vec(), b"c".to_vec()]
    );
    assert_eq!(keys(&ranges[1]), [b"d".to_vec()]);
    assert!(ranges[2].is_empty());
    assert_eq!(keys(&ranges[3]), [b"c".to_vec(), b"d".to_vec()]);
    assert_eq!(ranges[1][0].1.as_ref(), b"4");
    assert!(session.evaluated_sequence() >= Some(sequence));
}

// -- reduce_many --

// A multi-thread runtime, so the server runs each reduction in its own task.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reduce_many_reduces_each_range_through_a_prefix() {
    let (_task, url) = exoware_simulator::open_temp().await.expect("open_temp");
    let store = StoreClient::builder()
        .url(&url)
        .retry_config(RetryConfig::disabled())
        .build()
        .expect("build client");
    let client = store.prefixed(StoreKeyPrefix::new("ns/").expect("prefix"));
    let row = |v: i64| {
        StoredRow {
            values: vec![Some(StoredValue::Int64(v))],
        }
        .encode()
        .to_vec()
    };
    store
        .unprefixed()
        .ingest()
        .put(&key(b"zz"), &row(9))
        .await
        .expect("put outside the prefix");
    let sequence = client
        .ingest()
        .put_many(&[
            (&key(b"a"), row(1).as_slice()),
            (&key(b"b"), row(1).as_slice()),
            (&key(b"c"), row(2).as_slice()),
            (&key(b"d"), row(2).as_slice()),
        ])
        .await
        .expect("put");

    let count = RangeReduceParams {
        reducers: vec![RangeReducerSpec {
            filter: None,
            op: RangeReduceOp::CountAll,
            expr: None,
        }],
        group_by: vec![],
        filter: None,
    };
    let count_by_value = RangeReduceParams {
        group_by: vec![KvExpr::Field(KvFieldRef::Value {
            index: 0,
            kind: KvFieldKind::Int64,
            nullable: true,
        })],
        ..count.clone()
    };
    let range = |start: &[u8], end: &[u8], params: usize| ReduceManyRange {
        start: key(start),
        end: key(end),
        params_index: params,
    };
    let ranges = [
        range(b"a", b"c", 0),
        range(b"a", b"d", 1),
        range(b"x", b"y", 1),
        // An empty end stays inside the prefix.
        range(b"c", b"", 0),
        // The same range again, as SQL sends a job's ranges once per job.
        range(b"a", b"c", 0),
    ];
    let session = client.create_session();
    let mut stream = session
        .range_reduce_many_stream(&[count.clone(), count_by_value], &ranges)
        .await
        .expect("range_reduce_many_stream");
    let value = |value: Option<exoware_sdk::query::KvReducedValueView<'_>>| {
        exoware_sdk::to_domain_reduced_value_from_view(&value.expect("value")).unwrap()
    };
    let mut scalars = Vec::new();
    let mut groups = Vec::new();
    let mut reported = Vec::new();
    while let Some(frame) = stream.next().await {
        let frame = frame.expect("frame");
        for result in frame.view().results.iter() {
            reported.push(result.range_index);
            for scalar in result.results.iter() {
                scalars.push((result.range_index, value(scalar.value.as_option().cloned())));
            }
            for group in result.groups.iter() {
                groups.push((
                    result.range_index,
                    value(group.group_values.first().cloned()),
                    value(group.results[0].value.as_option().cloned()),
                ));
            }
        }
    }
    reported.dedup();
    assert_eq!(reported, [0, 1, 2, 3, 4]);
    assert_eq!(
        scalars,
        [
            (0, KvReducedValue::UInt64(3)),
            (3, KvReducedValue::UInt64(2)),
            (4, KvReducedValue::UInt64(3)),
        ]
    );
    groups.sort_by_key(|(_, group, _)| format!("{group:?}"));
    assert_eq!(
        groups,
        [
            (1, KvReducedValue::Int64(1), KvReducedValue::UInt64(2)),
            (1, KvReducedValue::Int64(2), KvReducedValue::UInt64(2)),
        ]
    );
    assert!(session.evaluated_sequence() >= Some(sequence));

    let counts = client
        .query()
        .range_reduce_many(&[count], &[range(b"a", b"b", 0), range(b"b", b"", 0)])
        .await
        .expect("range_reduce_many");
    assert_eq!(
        counts,
        [
            vec![Some(KvReducedValue::UInt64(2))],
            vec![Some(KvReducedValue::UInt64(3))],
        ]
    );
}

// -- reduce (count_all) --

#[tokio::test]
async fn reduce_count_all() {
    let (client, _url) = spawn_client().await;
    let ka = key(b"ca");
    let kb = key(b"cb");
    let kc = key(b"cc");
    client
        .ingest()
        .put_many(&[(&ka, b"1"), (&kb, b"2"), (&kc, b"3")])
        .await
        .expect("put");

    let request = RangeReduceParams {
        reducers: vec![RangeReducerSpec {
            filter: None,
            op: RangeReduceOp::CountAll,
            expr: None,
        }],
        group_by: vec![],
        filter: None,
    };
    let results = client
        .query()
        .range_reduce(&key(b"ca"), &key(b"cc"), &request)
        .await
        .expect("reduce");
    assert_eq!(results.len(), 1);
    assert_eq!(results[0], Some(KvReducedValue::UInt64(3)));
}

// -- reduce (sum of uint64 field) --

#[tokio::test]
async fn reduce_sum_int64() {
    let (client, _url) = spawn_client().await;
    let ka = key(b"ua");
    let kb = key(b"ub");
    let kc = key(b"uc");
    let encode_row = |v: i64| -> Vec<u8> {
        StoredRow {
            values: vec![Some(StoredValue::Int64(v))],
        }
        .encode()
        .to_vec()
    };
    client
        .ingest()
        .put_many(&[
            (&ka, encode_row(10).as_slice()),
            (&kb, encode_row(20).as_slice()),
            (&kc, encode_row(30).as_slice()),
        ])
        .await
        .expect("put");

    let request = RangeReduceParams {
        reducers: vec![RangeReducerSpec {
            filter: None,
            op: RangeReduceOp::SumField,
            expr: Some(KvExpr::Field(KvFieldRef::Value {
                index: 0,
                kind: KvFieldKind::Int64,
                nullable: true,
            })),
        }],
        group_by: vec![],
        filter: None,
    };
    let results = client
        .query()
        .range_reduce(&key(b"ua"), &key(b"uc"), &request)
        .await
        .expect("reduce");
    assert_eq!(results.len(), 1);
    assert_eq!(results[0], Some(KvReducedValue::Int64(60)));
}

// -- prune via the prune ServiceClient --

#[tokio::test]
async fn prune_drop_all_removes_keys() {
    let (client, url, store) = spawn_client_with_store().await;

    let prefix = Prefix::from_byte(1);
    let ka = prefix.encode(b"aaa").expect("encode key a");
    let kb = prefix.encode(b"bbb").expect("encode key b");
    let kc = prefix.encode(b"ccc").expect("encode key c");
    client
        .ingest()
        .put_many(&[(&ka, b"va"), (&kb, b"vb"), (&kc, b"vc")])
        .await
        .expect("put");

    // Verify keys exist
    assert!(client.query().get(&ka).await.expect("get a").is_some());

    let prune_config = ClientConfig::new(url.parse::<http::Uri>().unwrap())
        .with_compression(connect_compression_registry());
    let prune_client = PruneServiceClient::new(PreferZstdHttpClient::plaintext(), prune_config);
    prune_client
        .prune(PruneRequest {
            policies: vec![Policy {
                keys: Some(ProtoKeysScope {
                    selector: Some(ProtoSelector {
                        prefix: Bytes::from(vec![1]),
                        payload_regex: "(?s-u)^.*$".to_string(),
                        ..Default::default()
                    })
                    .into(),
                    group_by: Some(PolicyGroupBy {
                        capture_groups: vec![],
                        ..Default::default()
                    })
                    .into(),
                    order_by: Default::default(),
                    ..Default::default()
                })
                .into(),
                retain: Some(PolicyRetain {
                    kind: Some(policy_retain::Kind::DropAll(Box::default())),
                    ..Default::default()
                })
                .into(),
                ..Default::default()
            }],
            ..Default::default()
        })
        .await
        .expect("prune");
    compact_state(&store).await;

    // All keys in this prefix should be gone
    assert!(client.query().get(&ka).await.expect("get a").is_none());
    assert!(client.query().get(&kb).await.expect("get b").is_none());
    assert!(client.query().get(&kc).await.expect("get c").is_none());
}

// -- explicit sequence reads --

#[tokio::test]
async fn create_session_with_min_sequence_number_reads_at_or_above_floor() {
    let (client, _url) = spawn_client().await;
    let k1 = key(b"s1");
    let k2 = key(b"s2");
    let seq1 = client.ingest().put(&k1, b"v1").await.expect("put1");
    let seq2 = client.ingest().put(&k2, b"v2").await.expect("put2");
    assert!(seq2 > seq1);

    let session = client.create_session_with_min_sequence_number(seq2);
    let got = session.get(&k2).await.expect("session get");
    assert_eq!(got.as_deref(), Some(b"v2".as_slice()));
}

// -- health --

#[tokio::test]
async fn health_endpoint() {
    let (client, _url) = spawn_client().await;
    assert!(client.client().health().await.expect("health"));
}

// -- batch put multiple keys --

#[tokio::test]
async fn put_batch_multiple_keys() {
    let (client, _url) = spawn_client().await;
    let ka = key(b"ba");
    let kb = key(b"bb");
    let kc = key(b"bc");
    client
        .ingest()
        .put_many(&[(&ka, b"1"), (&kb, b"2"), (&kc, b"3")])
        .await
        .expect("put batch");

    assert_eq!(
        client.query().get(&ka).await.expect("get a").as_deref(),
        Some(b"1".as_slice())
    );
    assert_eq!(
        client.query().get(&kb).await.expect("get b").as_deref(),
        Some(b"2".as_slice())
    );
    assert_eq!(
        client.query().get(&kc).await.expect("get c").as_deref(),
        Some(b"3".as_slice())
    );
}

// -- range stream --

#[tokio::test]
async fn range_stream_collects_all() {
    let (client, _url) = spawn_client().await;
    let ka = key(b"xa");
    let kb = key(b"xb");
    let kc = key(b"xc");
    let kd = key(b"xd");
    client
        .ingest()
        .put_many(&[(&ka, b"1"), (&kb, b"2"), (&kc, b"3"), (&kd, b"4")])
        .await
        .expect("put");

    let stream = client
        .query()
        .range_stream(
            &key(b"xa"),
            &key(b"xd"),
            100,
            std::num::NonZeroUsize::new(2).unwrap(),
        )
        .await
        .expect("range_stream");
    let rows = stream.collect().await.expect("collect");
    assert_eq!(rows.len(), 4);
    assert_eq!(rows[0].0.as_ref(), b"xa");
    assert_eq!(rows[3].0.as_ref(), b"xd");
}

// -- min_sequence_number consistency --

#[tokio::test]
async fn get_with_min_sequence_number() {
    let (client, _url) = spawn_client().await;
    let k = key(b"msn");
    let seq = client.ingest().put(&k, b"val").await.expect("put");
    let got = client
        .query()
        .get_with_min_sequence_number(&k, seq)
        .await
        .expect("get with min seq");
    assert_eq!(got.as_deref(), Some(b"val".as_slice()));
}

// -- prune keep_latest --

#[tokio::test]
async fn prune_keep_latest_retains_newest() {
    let (client, url, store) = spawn_client_with_store().await;

    let prefix = Prefix::from_byte(2);
    // Keys: prefix(family=2) + logical(3 bytes) + \x00\x00 + version(8 bytes big-endian u64)
    // This matches the regex: ^(?P<logical>.{3})\x00\x00(?P<version>.{8})$
    let make_key = |logical: &[u8; 3], version: u64| -> Key {
        let mut payload = Vec::with_capacity(3 + 2 + 8);
        payload.extend_from_slice(logical);
        payload.extend_from_slice(&[0x00, 0x00]);
        payload.extend_from_slice(&version.to_be_bytes());
        prefix.encode(&payload).expect("encode key")
    };

    let k_a1 = make_key(b"aaa", 1);
    let k_a2 = make_key(b"aaa", 2);
    let k_a3 = make_key(b"aaa", 3);
    let k_b1 = make_key(b"bbb", 1);

    client
        .ingest()
        .put_many(&[
            (&k_a1, b"a-v1"),
            (&k_a2, b"a-v2"),
            (&k_a3, b"a-v3"),
            (&k_b1, b"b-v1"),
        ])
        .await
        .expect("put");

    let prune_config = ClientConfig::new(url.parse::<http::Uri>().unwrap())
        .with_compression(connect_compression_registry());
    let prune_client = PruneServiceClient::new(PreferZstdHttpClient::plaintext(), prune_config);
    prune_client
        .prune(PruneRequest {
            policies: vec![Policy {
                keys: Some(ProtoKeysScope {
                    selector: Some(ProtoSelector {
                        prefix: Bytes::from(vec![2]),
                        payload_regex: "(?s-u)^(?P<logical>.{3})\\x00\\x00(?P<version>.{8})$"
                            .to_string(),
                        ..Default::default()
                    })
                    .into(),
                    group_by: Some(PolicyGroupBy {
                        capture_groups: vec!["logical".to_string()],
                        ..Default::default()
                    })
                    .into(),
                    order_by: Some(PolicyOrderBy {
                        capture_group: "version".to_string(),
                        encoding: PolicyOrderEncoding::POLICY_ORDER_ENCODING_U64_BE.into(),
                        ..Default::default()
                    })
                    .into(),
                    ..Default::default()
                })
                .into(),
                retain: Some(PolicyRetain {
                    kind: Some(policy_retain::Kind::KeepLatest(Box::new(
                        RetainKeepLatest {
                            count: 1,
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                })
                .into(),
                ..Default::default()
            }],
            ..Default::default()
        })
        .await
        .expect("prune keep_latest");
    compact_state(&store).await;

    // Only the newest version of group "aaa" (version=3) should survive
    assert!(client.query().get(&k_a1).await.expect("get a1").is_none());
    assert!(client.query().get(&k_a2).await.expect("get a2").is_none());
    assert_eq!(
        client.query().get(&k_a3).await.expect("get a3").as_deref(),
        Some(b"a-v3".as_slice())
    );

    // The only entry of group "bbb" is its latest, so it survives.
    assert_eq!(
        client.query().get(&k_b1).await.expect("get b1").as_deref(),
        Some(b"b-v1".as_slice())
    );
}

// -- reduce count_field, min_field, max_field --

#[tokio::test]
async fn reduce_count_min_max_field() {
    let (client, _url) = spawn_client().await;
    let encode_row = |v: i64| -> Vec<u8> {
        StoredRow {
            values: vec![Some(StoredValue::Int64(v))],
        }
        .encode()
        .to_vec()
    };
    client
        .ingest()
        .put_many(&[
            (&key(b"fa"), encode_row(10).as_slice()),
            (&key(b"fb"), encode_row(30).as_slice()),
            (&key(b"fc"), encode_row(20).as_slice()),
        ])
        .await
        .expect("put");

    let field = KvExpr::Field(KvFieldRef::Value {
        index: 0,
        kind: KvFieldKind::Int64,
        nullable: true,
    });
    let request = RangeReduceParams {
        reducers: vec![
            RangeReducerSpec {
                filter: None,
                op: RangeReduceOp::CountField,
                expr: Some(field.clone()),
            },
            RangeReducerSpec {
                filter: None,
                op: RangeReduceOp::MinField,
                expr: Some(field.clone()),
            },
            RangeReducerSpec {
                filter: None,
                op: RangeReduceOp::MaxField,
                expr: Some(field),
            },
        ],
        group_by: vec![],
        filter: None,
    };
    let results = client
        .query()
        .range_reduce(&key(b"fa"), &key(b"fc"), &request)
        .await
        .expect("reduce");
    assert_eq!(results.len(), 3);
    assert_eq!(results[0], Some(KvReducedValue::UInt64(3)));
    assert_eq!(results[1], Some(KvReducedValue::Int64(10)));
    assert_eq!(results[2], Some(KvReducedValue::Int64(30)));
}

// -- reduce with group_by --

#[tokio::test]
async fn reduce_grouped_count() {
    let (client, _url) = spawn_client().await;
    let prefix = Prefix::from_byte(1);
    let encode_row = |v: i64| -> Vec<u8> {
        StoredRow {
            values: vec![Some(StoredValue::Int64(v))],
        }
        .encode()
        .to_vec()
    };
    let ka1 = prefix.encode(b"a\x01").expect("encode");
    let ka2 = prefix.encode(b"a\x02").expect("encode");
    let kb1 = prefix.encode(b"b\x01").expect("encode");

    let sequence = client
        .ingest()
        .put_many(&[
            (&ka1, encode_row(1).as_slice()),
            (&ka2, encode_row(2).as_slice()),
            (&kb1, encode_row(3).as_slice()),
        ])
        .await
        .expect("put");

    let request = RangeReduceParams {
        reducers: vec![RangeReducerSpec {
            filter: None,
            op: RangeReduceOp::CountAll,
            expr: None,
        }],
        group_by: vec![KvExpr::Field(KvFieldRef::Key {
            byte_offset: 1,
            kind: KvFieldKind::FixedSizeBinary(1),
        })],
        filter: None,
    };
    let session = client.create_session();
    assert_eq!(session.min_sequence_number(), None);

    let mut stream = session
        .range_reduce_stream(&ka1, &kb1, &request)
        .await
        .expect("reduce");
    assert_eq!(session.min_sequence_number(), Some(sequence));

    let mut groups = 0;
    while let Some(frame) = stream.next().await {
        let frame = frame.expect("reduce frame");
        let frame = frame.view();
        let detail = frame
            .detail
            .as_option()
            .expect("query detail on every frame");
        assert_eq!(detail.sequence_number, sequence);
        assert_eq!(session.min_sequence_number(), Some(sequence));
        groups += frame.groups.len();
    }
    assert_eq!(groups, 2);
}

// -- prune via StoreClient::prune() --

#[tokio::test]
async fn store_client_prune_drop_all() {
    let (client, _url, store) = spawn_client_with_store().await;

    let prefix = Prefix::from_byte(5);
    let ka = prefix.encode(b"pa").expect("encode");
    let kb = prefix.encode(b"pb").expect("encode");
    client
        .ingest()
        .put_many(&[(&ka, b"v1"), (&kb, b"v2")])
        .await
        .expect("put");
    assert!(client.query().get(&ka).await.expect("get").is_some());

    client
        .prune()
        .prune(&[prune_policy::PrunePolicy {
            scope: prune_policy::KeysScope {
                selector: DomainSelector {
                    prefix: Bytes::from(vec![5]),
                    payload_regex: ".*".into(),
                },
                group_by: prune_policy::GroupBy::default(),
                order_by: None,
            },
            retain: prune_policy::RetainPolicy::DropAll,
        }])
        .await
        .expect("prune");
    compact_state(&store).await;

    assert!(client.query().get(&ka).await.expect("get").is_none());
    assert!(client.query().get(&kb).await.expect("get").is_none());
}

// -- prune with GreaterThan retain --

#[tokio::test]
async fn prune_greater_than_retains_above_threshold() {
    let (client, url, store) = spawn_client_with_store().await;

    let prefix = Prefix::from_byte(3);
    let make_key = |logical: &[u8; 2], version: u64| -> Key {
        let mut payload = Vec::with_capacity(2 + 8);
        payload.extend_from_slice(logical);
        payload.extend_from_slice(&version.to_be_bytes());
        prefix.encode(&payload).expect("encode")
    };

    let k_a10 = make_key(b"aa", 10);
    let k_a20 = make_key(b"aa", 20);
    let k_a30 = make_key(b"aa", 30);

    client
        .ingest()
        .put_many(&[(&k_a10, b"v10"), (&k_a20, b"v20"), (&k_a30, b"v30")])
        .await
        .expect("put");

    let prune_config = ClientConfig::new(url.parse::<http::Uri>().unwrap())
        .with_compression(connect_compression_registry());
    let prune_client = PruneServiceClient::new(PreferZstdHttpClient::plaintext(), prune_config);
    prune_client
        .prune(PruneRequest {
            policies: vec![Policy {
                keys: Some(ProtoKeysScope {
                    selector: Some(ProtoSelector {
                        prefix: Bytes::from(vec![3]),
                        payload_regex: "(?s-u)^(?P<logical>.{2})(?P<version>.{8})$".to_string(),
                        ..Default::default()
                    })
                    .into(),
                    group_by: Some(PolicyGroupBy {
                        capture_groups: vec!["logical".to_string()],
                        ..Default::default()
                    })
                    .into(),
                    order_by: Some(PolicyOrderBy {
                        capture_group: "version".to_string(),
                        encoding: PolicyOrderEncoding::POLICY_ORDER_ENCODING_U64_BE.into(),
                        ..Default::default()
                    })
                    .into(),
                    ..Default::default()
                })
                .into(),
                retain: Some(PolicyRetain {
                    kind: Some(policy_retain::Kind::GreaterThan(Box::new(
                        RetainGreaterThan {
                            threshold: 20,
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                })
                .into(),
                ..Default::default()
            }],
            ..Default::default()
        })
        .await
        .expect("prune greater_than");
    compact_state(&store).await;

    assert!(client.query().get(&k_a10).await.expect("get a10").is_none());
    assert!(client.query().get(&k_a20).await.expect("get a20").is_none());
    assert!(client.query().get(&k_a30).await.expect("get a30").is_some());
}
