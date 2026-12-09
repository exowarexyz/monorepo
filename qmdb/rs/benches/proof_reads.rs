//! Current-state proof reads (ordered GetRange, ordered and unordered GetMany) against a
//! store that delays every query, so the time mostly counts serial store round trips.
//!
//! `QMDB_PROOF_BENCH_DELAY_MS` sets the delay (default 10). `QMDB_PROOF_BENCH_RUNS` sets
//! the runs per case (default 5, at least 1). Each line reports the median, fastest and
//! slowest time and the fewest and most store queries one call sent. Each run uses a new
//! client, so no read is cached.

#[path = "../tests/common/mod.rs"]
mod common;

use common::CountingQuery;
use commonware_cryptography::{Hasher as _, Sha256};
use commonware_runtime::{
    buffer::paged::CacheRef, tokio as cw_tokio, Runner as _, Supervisor as _,
};
use commonware_storage::{
    merkle::{mmr, Location},
    qmdb::{
        any::{
            ordered::variable::Update as OrderedUpdate,
            unordered::variable::Update as UnorderedUpdate,
        },
        current::{ordered::variable::Db as OrderedDb, unordered::variable::Db as UnorderedDb},
    },
    translator::TwoCap,
};
use commonware_utils::{NZUsize, NZU16, NZU32, NZU64};
use exoware_qmdb::{adapter::upload::Publication, proof::KeyLookupProof};
use exoware_sdk::{
    limits::{MAX_KEY_LEN, MAX_VALUE_LEN},
    StoreClient,
};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

/// Bitmap chunk size in bytes.
const N: usize = 32;

/// Keys written to each source database.
const KEYS: usize = 2048;

/// Keys or range entries requested by each multi-key benchmark case.
const BATCH: usize = 100;

/// First key index sampled by the benchmark cases.
const FIRST: usize = 500;

type Family = mmr::Family;
type Digest = commonware_cryptography::sha256::Digest;
type OrderedPublication = Publication<Family, Digest, OrderedUpdate<Vec<u8>, Vec<u8>>, N>;
type UnorderedPublication = Publication<Family, Digest, UnorderedUpdate<Digest, Vec<u8>>, N>;
type OrderedClient = exoware_qmdb::adapter::Ordered<Family, Sha256, Vec<u8>, Vec<u8>, N>;
type UnorderedClient = exoware_qmdb::adapter::Unordered<Family, Sha256, Digest, Vec<u8>, N>;
type OrderedSourceDb = OrderedDb<
    Family,
    cw_tokio::Context,
    Vec<u8>,
    Vec<u8>,
    Sha256,
    TwoCap,
    N,
    commonware_parallel::Sequential,
>;
type UnorderedSourceDb = UnorderedDb<
    Family,
    cw_tokio::Context,
    Digest,
    Vec<u8>,
    Sha256,
    TwoCap,
    N,
    commonware_parallel::Sequential,
>;

/// A store whose writes are immediate and whose queries each wait `delay`.
async fn delayed_store(delay: Duration) -> (Arc<CountingQuery>, StoreClient) {
    let (query, client, _servers) = common::counting_store().await;
    *query.delay.lock().unwrap() = delay;
    (query, client)
}

fn key_cfg() -> <Vec<u8> as commonware_codec::Read>::Cfg {
    ((0..=MAX_KEY_LEN).into(), ())
}

fn value_cfg() -> <Vec<u8> as commonware_codec::Read>::Cfg {
    ((0..=MAX_VALUE_LEN).into(), ())
}

fn ordered_key(index: usize) -> Vec<u8> {
    format!("k-{index:08}").into_bytes()
}

fn unordered_key(index: usize) -> Digest {
    Sha256::hash(&[&(index as u64).to_be_bytes()])
}

/// Publications and tip of a source database holding `KEYS` keys.
struct Source<P> {
    latest: Location<Family>,
    publications: [P; 2],
}

async fn ordered_source() -> Source<OrderedPublication> {
    tokio::task::spawn_blocking(|| {
        cw_tokio::Runner::default().start(|context| async move {
            let cfg = common::current_variable_config(
                "proof_reads_ordered",
                CacheRef::new(NZU16!(64), NZUsize!(8)),
                (key_cfg(), value_cfg()),
                NZU64!(8),
            );
            let mut db = OrderedSourceDb::init(context.child("proof_reads_ordered"), cfg, None)
                .await
                .unwrap();
            let initial = Publication::initial(&db).unwrap();
            let mut batch = db.new_batch();
            for index in 0..KEYS {
                batch = batch.write(ordered_key(index), Some(vec![0x5a; 32]));
            }
            let batch = batch.merkleize(&db).await.unwrap();
            let publication = Publication::from_batch(&batch, &db).unwrap();
            db = db.apply_batch(batch).await.unwrap();
            let latest = db.bounds().end - 1;
            db.destroy().await.unwrap();
            Source {
                latest,
                publications: [initial, publication],
            }
        })
    })
    .await
    .unwrap()
}

async fn unordered_source() -> Source<UnorderedPublication> {
    tokio::task::spawn_blocking(|| {
        cw_tokio::Runner::default().start(|context| async move {
            let cfg = common::current_variable_config(
                "proof_reads_unordered",
                CacheRef::new(NZU16!(64), NZUsize!(8)),
                ((), value_cfg()),
                NZU64!(8),
            );
            let mut db = UnorderedSourceDb::init(context.child("proof_reads_unordered"), cfg, None)
                .await
                .unwrap();
            let initial = Publication::initial(&db).unwrap();
            let mut batch = db.new_batch();
            for index in 0..KEYS {
                batch = batch.write(unordered_key(index), Some(vec![0x5a; 32]));
            }
            let batch = batch.merkleize(&db).await.unwrap();
            let publication = Publication::from_batch(&batch, &db).unwrap();
            db = db.apply_batch(batch).await.unwrap();
            let latest = db.bounds().end - 1;
            db.destroy().await.unwrap();
            Source {
                latest,
                publications: [initial, publication],
            }
        })
    })
    .await
    .unwrap()
}

/// Times one call per run on a client from `client` and prints the median, fastest and
/// slowest time and the fewest and most queries one call sent.
async fn measure<C, Fut>(
    name: &str,
    runs: usize,
    query: &CountingQuery,
    client: impl Fn() -> C,
    call: impl Fn(C) -> Fut,
) where
    Fut: std::future::Future<Output = ()>,
{
    let mut times = Vec::with_capacity(runs);
    let mut queries = Vec::with_capacity(runs);
    for _ in 0..runs {
        let client = client();
        query.take_calls();
        let start = Instant::now();
        call(client).await;
        times.push(start.elapsed());
        let calls = query.take_calls();
        queries.push(calls.get + calls.get_many + calls.range + calls.range_many);
    }
    times.sort();
    queries.sort();
    println!(
        "case={name} median_ms={:.1} min_ms={:.1} max_ms={:.1} min_queries={} max_queries={}",
        times[runs / 2].as_secs_f64() * 1e3,
        times[0].as_secs_f64() * 1e3,
        times[runs - 1].as_secs_f64() * 1e3,
        queries[0],
        queries[runs - 1],
    );
}

async fn check_ordered_get_many(
    client: OrderedClient,
    tip: Location<Family>,
    keys: &[Vec<u8>],
    hit: bool,
) {
    let proofs = client.get_many_proofs(tip, keys, None).await.unwrap();
    assert_eq!(proofs.len(), keys.len());
    assert!(proofs
        .iter()
        .all(|proof| matches!(proof, KeyLookupProof::Hit(_)) == hit));
}

async fn run(delay: Duration, runs: usize) {
    let (ordered_query, ordered_store) = delayed_store(delay).await;
    let source = ordered_source().await;
    common::commit_publications(&ordered_store.unprefixed(), &source.publications)
        .await
        .unwrap();
    let latest = source.latest;
    let new_ordered = || {
        OrderedClient::new(
            ordered_store.unprefixed(),
            (key_cfg(), value_cfg()),
            key_cfg(),
        )
    };
    let hits: Vec<Vec<u8>> = (0..BATCH).map(|i| ordered_key(FIRST + 7 * i)).collect();
    let misses: Vec<Vec<u8>> = (0..BATCH)
        .map(|i| format!("k-{:08}x", FIRST + 7 * i).into_bytes())
        .collect();
    let one = vec![ordered_key(FIRST)];

    // A start key that is stored needs no start proof. One just below it does.
    let range = |start: Vec<u8>, start_proof: bool| {
        move |client: OrderedClient| {
            let start = start.clone();
            async move {
                let proof = client
                    .get_range_proof(latest, start, None, NZU32!(BATCH as u32), None)
                    .await
                    .unwrap();
                assert_eq!(proof.entries.len(), BATCH);
                assert_eq!(proof.start_proof.is_some(), start_proof);
            }
        }
    };
    let absent_start = format!("k-{:08}x", FIRST - 1).into_bytes();
    let query = &ordered_query;
    measure(
        "ordered_get_range_100",
        runs,
        query,
        new_ordered,
        range(ordered_key(FIRST), false),
    )
    .await;
    measure(
        "ordered_get_range_100_absent_start",
        runs,
        query,
        new_ordered,
        range(absent_start, true),
    )
    .await;
    measure(
        "ordered_get_many_100_hits",
        runs,
        query,
        new_ordered,
        |client| check_ordered_get_many(client, latest, &hits, true),
    )
    .await;
    measure(
        "ordered_get_many_100_misses",
        runs,
        query,
        new_ordered,
        |client| check_ordered_get_many(client, latest, &misses, false),
    )
    .await;
    measure(
        "ordered_get_many_1_hit",
        runs,
        query,
        new_ordered,
        |client| check_ordered_get_many(client, latest, &one, true),
    )
    .await;

    let (unordered_query, unordered_store) = delayed_store(delay).await;
    let source = unordered_source().await;
    common::commit_publications(&unordered_store.unprefixed(), &source.publications)
        .await
        .unwrap();
    let latest = source.latest;
    let keys: Vec<Digest> = (0..BATCH).map(|i| unordered_key(FIRST + 7 * i)).collect();
    measure(
        "unordered_get_many_100_hits",
        runs,
        &unordered_query,
        || UnorderedClient::new(unordered_store.unprefixed(), ((), value_cfg())),
        async |client: UnorderedClient| {
            let proofs = client.get_hit_proofs(latest, &keys, None).await.unwrap();
            assert_eq!(proofs.len(), keys.len());
        },
    )
    .await;
}

fn main() {
    let env = |name: &str, default: u64| {
        std::env::var(name)
            .ok()
            .map_or(default, |value| value.parse().unwrap())
    };
    let delay = Duration::from_millis(env("QMDB_PROOF_BENCH_DELAY_MS", 10));
    let runs = env("QMDB_PROOF_BENCH_RUNS", 5) as usize;
    assert!(runs > 0, "QMDB_PROOF_BENCH_RUNS must be at least 1");
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(run(delay, runs));
}
