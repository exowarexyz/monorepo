//! Contract tests for RocksDB simulator pruning (user-key scopes via `Prune`) and sequence-log
//! retention (continuously enforced via `Retention`/`SetRetention`).
//!
//! A prune reply does not promise that the rows its policies remove are gone, so a key-prune
//! test compacts the state before it expects a row to be gone.

use bytes::Bytes;
use exoware_sdk::{
    keys::Prefix,
    kv_codec::Utf8,
    prune_policy::{
        GroupBy, KeysScope, OrderBy, OrderEncoding, PrunePolicy, PrunePolicyDocument, RetainPolicy,
        PRUNE_POLICY_DOCUMENT_VERSION,
    },
    retention::RetentionPolicy,
    selector::Selector,
};
use exoware_server::{
    BatchCursor, BatchRequest, Log, Prune, Query, RangeMode, RangeRow, RangeSpec, Retention,
    Sequence,
};
use exoware_simulator::RocksStore;
use std::{
    future::Future,
    num::{NonZeroU64, NonZeroUsize},
};
use tempfile::tempdir;

const TEST_PREFIX: u8 = 1;

fn block_on<T>(future: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(future)
}

fn versioned_key(logical: &[u8], version: u64) -> Bytes {
    versioned_key_in(TEST_PREFIX, logical, version)
}

/// A versioned key under the one-byte prefix `family`.
fn versioned_key_in(family: u8, logical: &[u8], version: u64) -> Bytes {
    let mut payload = Vec::new();
    payload.extend_from_slice(logical);
    payload.extend_from_slice(b"\0\0");
    payload.extend_from_slice(&version.to_be_bytes());
    Prefix::from_byte(family)
        .encode(&payload)
        .expect("encode key")
}

fn put_batch(store: &RocksStore, kvs: Vec<(Bytes, Bytes)>) -> u64 {
    block_on(store.put_batch(kvs)).expect("put_batch")
}

fn put_one(store: &RocksStore, key: &'static [u8], value: &'static [u8]) -> u64 {
    put_batch(
        store,
        vec![(Bytes::from_static(key), Bytes::from_static(value))],
    )
}

fn get_value(store: &RocksStore, key: &Bytes) -> Option<Bytes> {
    block_on(store.get(key.clone())).expect("get").value
}

/// True when the log still serves a batch at `sequence`.
fn has_batch(store: &RocksStore, sequence: u64) -> bool {
    block_on(store.get_batch(sequence))
        .expect("get batch")
        .is_some()
}

fn oldest_retained(store: &RocksStore) -> Option<u64> {
    block_on(store.oldest_retained_sequence()).expect("oldest retained")
}

/// Drives the `Retention` RPC surface (async trait method) the way the server does.
fn set_retention(store: &RocksStore, policy: RetentionPolicy) -> Option<u64> {
    block_on(store.set_retention(policy)).expect("set_retention")
}

fn clear_retention(store: &RocksStore) -> Option<u64> {
    block_on(store.clear_retention()).expect("clear_retention")
}

fn prune_document(policies: &[PrunePolicy]) -> PrunePolicyDocument {
    PrunePolicyDocument {
        version: PRUNE_POLICY_DOCUMENT_VERSION,
        policies: policies.to_vec(),
    }
}

fn try_apply_prune(store: &RocksStore, policies: &[PrunePolicy]) -> Result<(), String> {
    block_on(store.apply_prune_policies(prune_document(policies)))
}

fn apply_prune(store: &RocksStore, policies: &[PrunePolicy]) {
    try_apply_prune(store, policies).expect("apply prune policies");
}

fn version_policy_with_encoding(retain: RetainPolicy, encoding: OrderEncoding) -> PrunePolicy {
    version_policy_in(TEST_PREFIX, retain, encoding)
}

/// A policy over the versioned keys under the one-byte prefix `family`.
fn version_policy_in(family: u8, retain: RetainPolicy, encoding: OrderEncoding) -> PrunePolicy {
    PrunePolicy {
        scope: KeysScope {
            selector: Selector {
                prefix: Bytes::from(vec![family]),
                payload_regex: Utf8::from(
                    "(?s-u)^(?P<logical>(?:\\x00\\xFF|[^\\x00])*)\\x00\\x00(?P<version>.{8})$",
                ),
            },
            group_by: GroupBy {
                capture_groups: vec![Utf8::from("logical")],
            },
            order_by: Some(OrderBy {
                capture_group: Utf8::from("version"),
                encoding,
            }),
        },
        retain,
    }
}

fn version_policy(retain: RetainPolicy) -> PrunePolicy {
    version_policy_with_encoding(retain, OrderEncoding::U64Be)
}

#[test]
fn keys_drop_all_deletes_matching_family_keys() {
    let dir = tempdir().expect("tempdir");
    let store = RocksStore::open(dir.path(), None).expect("open db");
    let a1 = versioned_key(b"a", 1);
    let b1 = versioned_key(b"b", 1);
    put_batch(
        &store,
        vec![
            (a1.clone(), Bytes::from_static(b"a1")),
            (b1.clone(), Bytes::from_static(b"b1")),
            (Bytes::from_static(b"raw"), Bytes::from_static(b"raw")),
        ],
    );

    apply_prune(&store, &[version_policy(RetainPolicy::DropAll)]);
    store.compact_state();

    assert!(get_value(&store, &a1).is_none());
    assert!(get_value(&store, &b1).is_none());
    assert_eq!(
        get_value(&store, &Bytes::from_static(b"raw")).as_deref(),
        Some(b"raw".as_slice())
    );
}

#[test]
fn keys_keep_latest_deletes_old_versions_without_advancing_sequence() {
    let dir = tempdir().expect("tempdir");
    let store = RocksStore::open(dir.path(), None).expect("open db");
    let v1 = versioned_key(b"row", 1);
    let v2 = versioned_key(b"row", 2);
    let v3 = versioned_key(b"row", 3);
    let initial_sequence = put_batch(
        &store,
        vec![
            (v1.clone(), Bytes::from_static(b"v1")),
            (v2.clone(), Bytes::from_static(b"v2")),
            (v3.clone(), Bytes::from_static(b"v3")),
        ],
    );

    apply_prune(
        &store,
        &[version_policy(RetainPolicy::KeepLatest {
            count: NonZeroUsize::MIN,
        })],
    );
    store.compact_state();

    assert!(get_value(&store, &v1).is_none());
    assert!(get_value(&store, &v2).is_none());
    assert_eq!(get_value(&store, &v3).as_deref(), Some(b"v3".as_slice()));
    assert_eq!(store.current_sequence(), initial_sequence);
    assert!(block_on(store.get_batch(initial_sequence + 1))
        .expect("get batch")
        .is_none());
}

#[test]
fn key_prune_is_idempotent_when_reapplied() {
    let dir = tempdir().expect("tempdir");
    let store = RocksStore::open(dir.path(), None).expect("open db");
    let v1 = versioned_key(b"row", 1);
    let v2 = versioned_key(b"row", 2);
    let v3 = versioned_key(b"row", 3);
    let initial_sequence = put_batch(
        &store,
        vec![
            (v1.clone(), Bytes::from_static(b"v1")),
            (v2.clone(), Bytes::from_static(b"v2")),
            (v3.clone(), Bytes::from_static(b"v3")),
        ],
    );
    let policy = version_policy(RetainPolicy::KeepLatest {
        count: NonZeroUsize::MIN,
    });
    let rows = |store: &RocksStore| [&v1, &v2, &v3].map(|key| get_value(store, key));
    let pruned = [None, None, Some(Bytes::from_static(b"v3"))];

    apply_prune(&store, std::slice::from_ref(&policy));
    store.compact_state();
    assert_eq!(rows(&store), pruned);
    let sequence_after_first_prune = store.current_sequence();

    apply_prune(&store, &[policy]);
    store.compact_state();
    assert_eq!(rows(&store), pruned);
    assert_eq!(sequence_after_first_prune, initial_sequence);
    assert_eq!(store.current_sequence(), sequence_after_first_prune);
    assert!(block_on(store.get_batch(sequence_after_first_prune + 1))
        .expect("get batch")
        .is_none());
}

#[test]
fn keys_threshold_retains_greater_than_or_equal_versions() {
    let dir = tempdir().expect("tempdir");
    let store = RocksStore::open(dir.path(), None).expect("open db");
    let v3 = versioned_key(b"row", 3);
    let v4 = versioned_key(b"row", 4);
    let v5 = versioned_key(b"row", 5);
    put_batch(
        &store,
        vec![
            (v3.clone(), Bytes::from_static(b"v3")),
            (v4.clone(), Bytes::from_static(b"v4")),
            (v5.clone(), Bytes::from_static(b"v5")),
        ],
    );

    apply_prune(
        &store,
        &[version_policy(RetainPolicy::GreaterThanOrEqual {
            threshold: 4,
        })],
    );
    store.compact_state();

    assert!(get_value(&store, &v3).is_none());
    assert_eq!(get_value(&store, &v4).as_deref(), Some(b"v4".as_slice()));
    assert_eq!(get_value(&store, &v5).as_deref(), Some(b"v5".as_slice()));
}

/// A rule reads only the captures it uses. `DropAll` removes a key whose
/// payload the regex matches whole, and a threshold reads the order value alone.
#[test]
fn retention_rules_ignore_unused_captures() {
    let dir = tempdir().expect("tempdir");
    let store = RocksStore::open(dir.path(), None).expect("open db");
    let version = || {
        Some(OrderBy {
            capture_group: Utf8::from("version"),
            encoding: OrderEncoding::U64Be,
        })
    };
    let drop_all = PrunePolicy {
        scope: KeysScope {
            selector: Selector {
                prefix: Bytes::from(vec![0x21]),
                payload_regex: Utf8::from("(?s-u)^(?P<version>.*)$"),
            },
            group_by: GroupBy::default(),
            order_by: version(),
        },
        retain: RetainPolicy::DropAll,
    };
    let threshold = PrunePolicy {
        scope: KeysScope {
            selector: Selector {
                prefix: Bytes::from(vec![0x22]),
                payload_regex: Utf8::from("(?s-u)^(?P<tag>t)?(?P<version>.{8})$"),
            },
            group_by: GroupBy {
                capture_groups: vec![Utf8::from("tag")],
            },
            order_by: version(),
        },
        retain: RetainPolicy::GreaterThan { threshold: 5 },
    };

    // The first key has no eight-byte version, and the other two have no tag.
    let short = Prefix::from_byte(0x21)
        .encode(b"short")
        .expect("encode key");
    let below = Prefix::from_byte(0x22)
        .encode(&4u64.to_be_bytes())
        .expect("encode key");
    let above = Prefix::from_byte(0x22)
        .encode(&9u64.to_be_bytes())
        .expect("encode key");
    put_batch(
        &store,
        vec![
            (short.clone(), Bytes::from_static(b"dropped")),
            (below.clone(), Bytes::from_static(b"below")),
            (above.clone(), Bytes::from_static(b"above")),
        ],
    );

    apply_prune(&store, &[drop_all, threshold]);
    store.compact_state();

    assert!(get_value(&store, &short).is_none());
    assert!(get_value(&store, &below).is_none());
    assert_eq!(
        get_value(&store, &above).as_deref(),
        Some(b"above".as_slice())
    );
}

#[test]
fn keys_threshold_retention_rejects_i64_ordering() {
    let dir = tempdir().expect("tempdir");
    let store = RocksStore::open(dir.path(), None).expect("open db");
    let v1 = versioned_key(b"row", 1);
    put_batch(&store, vec![(v1.clone(), Bytes::from_static(b"v1"))]);

    let err = try_apply_prune(
        &store,
        &[version_policy_with_encoding(
            RetainPolicy::GreaterThanOrEqual { threshold: 1 << 63 },
            OrderEncoding::I64Be,
        )],
    )
    .expect_err("i64 threshold retention should be rejected");

    assert!(err.contains("threshold retention currently requires order_by.encoding = u64_be"));
    assert_eq!(get_value(&store, &v1).as_deref(), Some(b"v1".as_slice()));
}

/// An installed rule keeps evicting as later batches arrive, with no further RPC.
/// The window of `keep_latest{2}` follows the frontier across two more batches, moved by ingest
/// alone.
#[test]
fn retention_keep_latest_tracks_frontier_continuously() {
    let dir = tempdir().expect("tempdir");
    let store = RocksStore::open(dir.path(), None).expect("open db");
    put_one(&store, b"a", b"1");
    put_one(&store, b"b", b"2");
    put_one(&store, b"c", b"3");

    // Against frontier 3 the rule keeps the newest two batches as soon as the call returns.
    assert_eq!(
        set_retention(
            &store,
            RetentionPolicy::KeepLatest {
                count: NonZeroU64::new(2).unwrap()
            }
        ),
        Some(2)
    );
    assert!(!has_batch(&store, 1));
    assert!(has_batch(&store, 2));
    assert!(has_batch(&store, 3));
    assert_eq!(store.current_sequence(), 3);

    // Two more batches, no new RPC. The cutoff follows the published frontier, so the retained
    // window slides forward to [4, 5].
    put_one(&store, b"d", b"4");
    put_one(&store, b"e", b"5");

    assert!(!has_batch(&store, 2));
    assert!(!has_batch(&store, 3));
    assert!(has_batch(&store, 4));
    assert!(has_batch(&store, 5));
    assert_eq!(oldest_retained(&store), Some(4));

    // Retention never advances the ingest frontier; it only evicts log rows.
    assert_eq!(store.current_sequence(), 5);
}

#[test]
fn retention_greater_than_and_greater_than_or_equal_thresholds() {
    let dir = tempdir().expect("tempdir");
    let store = RocksStore::open(dir.path(), None).expect("open db");
    put_one(&store, b"a", b"1");
    put_one(&store, b"b", b"2");
    put_one(&store, b"c", b"3");
    put_one(&store, b"d", b"4");
    put_one(&store, b"e", b"5");

    // `greater_than{2}` retains sequence numbers strictly above 2, so the floor is 3.
    assert_eq!(
        set_retention(&store, RetentionPolicy::GreaterThan { threshold: 2 }),
        Some(3)
    );
    assert!(!has_batch(&store, 1));
    assert!(!has_batch(&store, 2));
    assert!(has_batch(&store, 3));

    // Tightening to `greater_than_or_equal{4}` moves the floor to 4 (4 itself is retained).
    assert_eq!(
        set_retention(&store, RetentionPolicy::GreaterThanOrEqual { threshold: 4 }),
        Some(4)
    );
    assert!(!has_batch(&store, 3));
    assert!(has_batch(&store, 4));
    assert!(has_batch(&store, 5));
    assert_eq!(store.current_sequence(), 5);
}

#[test]
fn retention_drop_all_keeps_log_empty_as_batches_arrive() {
    let dir = tempdir().expect("tempdir");
    let store = RocksStore::open(dir.path(), None).expect("open db");
    put_one(&store, b"a", b"1");
    put_one(&store, b"b", b"2");

    // drop_all evicts everything up to the live frontier; the log has no retained row.
    assert_eq!(set_retention(&store, RetentionPolicy::DropAll), None);
    assert_eq!(oldest_retained(&store), None);
    assert!(!has_batch(&store, 1));
    assert!(!has_batch(&store, 2));

    // Later batches are evicted continuously, so the log stays empty without another RPC. The
    // ingest frontier still advances (put_batch returns the committed sequence).
    let third = put_one(&store, b"c", b"3");
    assert_eq!(third, 3);
    assert_eq!(store.current_sequence(), 3);
    assert_eq!(oldest_retained(&store), None);
    assert!(!has_batch(&store, 3));
}

#[test]
fn retention_clear_stops_the_cutoff_moving() {
    let dir = tempdir().expect("tempdir");
    let store = RocksStore::open(dir.path(), None).expect("open db");
    put_one(&store, b"a", b"1");
    put_one(&store, b"b", b"2");
    put_one(&store, b"c", b"3");

    assert_eq!(
        set_retention(
            &store,
            RetentionPolicy::KeepLatest {
                count: NonZeroU64::new(2).unwrap()
            }
        ),
        Some(2)
    );
    assert!(!has_batch(&store, 1));

    // Clearing keeps the cutoff where it is, so already-evicted batches stay evicted.
    assert_eq!(clear_retention(&store), Some(2));
    assert!(!has_batch(&store, 1));

    // With the rule cleared the cutoff stops moving, so batches 4 and 5 join 2 and 3
    // untouched.
    put_one(&store, b"d", b"4");
    put_one(&store, b"e", b"5");
    assert_eq!(oldest_retained(&store), Some(2));
    for sequence in 2..=5 {
        assert!(has_batch(&store, sequence), "batch {sequence} must survive");
    }
}

/// Key pruning (`Prune`) and sequence-log retention (`SetRetention`) target different data and
/// compose. The prune's policy removes key rows, retention evicts log batches, and neither
/// advances the ingest frontier.
#[test]
fn keys_prune_and_retention_compose() {
    let dir = tempdir().expect("tempdir");
    let (v1, v2, v3, last) = {
        let store = RocksStore::open(dir.path(), None).expect("open db");
        let v1 = versioned_key(b"row", 1);
        let v2 = versioned_key(b"row", 2);
        let v3 = versioned_key(b"row", 3);
        put_batch(&store, vec![(v1.clone(), Bytes::from_static(b"v1"))]);
        put_batch(&store, vec![(v2.clone(), Bytes::from_static(b"v2"))]);
        let last = put_batch(&store, vec![(v3.clone(), Bytes::from_static(b"v3"))]);

        // Prune keeps only the newest key version; retention keeps only the newest log batch.
        apply_prune(
            &store,
            &[version_policy(RetainPolicy::KeepLatest {
                count: NonZeroUsize::MIN,
            })],
        );
        store.compact_state();
        assert_eq!(
            set_retention(
                &store,
                RetentionPolicy::KeepLatest {
                    count: NonZeroU64::MIN
                }
            ),
            Some(last)
        );

        assert!(get_value(&store, &v1).is_none());
        assert!(get_value(&store, &v2).is_none());
        assert_eq!(get_value(&store, &v3).as_deref(), Some(b"v3".as_slice()));
        assert!(!has_batch(&store, last - 2));
        assert!(!has_batch(&store, last - 1));
        assert!(has_batch(&store, last));
        assert_eq!(store.current_sequence(), last);
        (v1, v2, v3, last)
    };

    // The newest log row holds only the surviving version, so replaying it at the reopen brings
    // no pruned row back. The evicted batches stay evicted, and the frontier does not regress.
    let store = RocksStore::open(dir.path(), None).expect("reopen db");
    assert_eq!(store.current_sequence(), last);
    assert!(get_value(&store, &v1).is_none());
    assert!(get_value(&store, &v2).is_none());
    assert_eq!(get_value(&store, &v3).as_deref(), Some(b"v3".as_slice()));
    assert!(!has_batch(&store, last - 1));
    assert!(has_batch(&store, last));
}

#[test]
fn retention_drop_all_survives_reopen() {
    let dir = tempdir().expect("tempdir");
    let last = {
        let store = RocksStore::open(dir.path(), None).expect("open db");
        put_batch(
            &store,
            vec![(versioned_key(b"row", 1), Bytes::from_static(b"v1"))],
        );
        let last = put_batch(
            &store,
            vec![(versioned_key(b"row", 2), Bytes::from_static(b"v2"))],
        );
        set_retention(&store, RetentionPolicy::DropAll);
        assert!(block_on(store.oldest_retained_sequence())
            .expect("oldest")
            .is_none());
        last
    };

    // Every batch is evicted. The reopened store derives the frontier from the log rows still
    // on disk, or from the state floor once their files are dropped, so it never issues an
    // acknowledged sequence number again.
    let store = RocksStore::open(dir.path(), None).expect("reopen db");
    assert_eq!(store.current_sequence(), last);
    let next = put_batch(
        &store,
        vec![(versioned_key(b"row", 3), Bytes::from_static(b"v3"))],
    );
    assert_eq!(next, last + 1);
    // The restored rule keeps evicting, so the new batch never lingers in the log.
    assert_eq!(oldest_retained(&store), None);
}

/// All versions of the group are written in one batch. Its log row is the newest, and with no log
/// eviction it is above the state floor, so reopening re-applies it and the pruned versions are
/// readable again. The stored `KeepLatest` policy removes them again at the next compaction.
#[test]
fn keep_latest_prunes_replayed_versions_after_reopen() {
    let dir = tempdir().expect("tempdir");
    let (v1, v2, v3) = {
        let store = RocksStore::open(dir.path(), None).expect("open db");
        let v1 = versioned_key(b"row", 1);
        let v2 = versioned_key(b"row", 2);
        let v3 = versioned_key(b"row", 3);

        // All versions land in one batch, so one retained log row holds the pruned keys.
        put_batch(
            &store,
            vec![
                (v1.clone(), Bytes::from_static(b"v1")),
                (v2.clone(), Bytes::from_static(b"v2")),
                (v3.clone(), Bytes::from_static(b"v3")),
            ],
        );

        apply_prune(
            &store,
            &[version_policy(RetainPolicy::KeepLatest {
                count: NonZeroUsize::MIN,
            })],
        );
        store.compact_state();
        assert!(get_value(&store, &v1).is_none());
        assert!(get_value(&store, &v2).is_none());
        (v1, v2, v3)
    };

    let store = RocksStore::open(dir.path(), None).expect("reopen db");
    assert_eq!(get_value(&store, &v1).as_deref(), Some(b"v1".as_slice()));
    assert_eq!(get_value(&store, &v2).as_deref(), Some(b"v2".as_slice()));

    store.compact_state();
    assert!(get_value(&store, &v1).is_none());
    assert!(get_value(&store, &v2).is_none());
    assert_eq!(get_value(&store, &v3).as_deref(), Some(b"v3".as_slice()));
}

/// A prune reply means the policy is installed. The rows it removes stay readable until a
/// compaction takes the files that hold them.
#[test]
fn prune_reply_leaves_rows_until_a_compaction() {
    let dir = tempdir().expect("tempdir");
    let store = RocksStore::open(dir.path(), None).expect("open db");
    let a1 = versioned_key(b"a", 1);
    put_batch(&store, vec![(a1.clone(), Bytes::from_static(b"a1"))]);

    apply_prune(&store, &[version_policy(RetainPolicy::DropAll)]);
    assert_eq!(get_value(&store, &a1).as_deref(), Some(b"a1".as_slice()));

    store.compact_state();
    assert!(get_value(&store, &a1).is_none());
}

/// An installed policy also removes a row written after the request, as it removes one written
/// before.
#[test]
fn prune_policy_stands_for_rows_written_later() {
    let dir = tempdir().expect("tempdir");
    let store = RocksStore::open(dir.path(), None).expect("open db");
    apply_prune(&store, &[version_policy(RetainPolicy::DropAll)]);

    let a1 = versioned_key(b"a", 1);
    put_batch(
        &store,
        vec![
            (a1.clone(), Bytes::from_static(b"a1")),
            (Bytes::from_static(b"raw"), Bytes::from_static(b"raw")),
        ],
    );
    store.compact_state();

    assert!(get_value(&store, &a1).is_none());
    assert_eq!(
        get_value(&store, &Bytes::from_static(b"raw")).as_deref(),
        Some(b"raw".as_slice())
    );
}

/// A request's document replaces the installed one as a whole. A policy that the request does
/// not repeat stops applying, and the rows that only it selected stay.
#[test]
fn prune_request_replaces_the_policies_of_earlier_requests() {
    const OTHER_PREFIX: u8 = 3;
    let dir = tempdir().expect("tempdir");
    let store = RocksStore::open(dir.path(), None).expect("open db");
    let drop_all = version_policy(RetainPolicy::DropAll);
    let threshold = version_policy_in(
        OTHER_PREFIX,
        RetainPolicy::GreaterThanOrEqual { threshold: 4 },
        OrderEncoding::U64Be,
    );
    let first = versioned_key(b"row", 1);
    let other_v3 = versioned_key_in(OTHER_PREFIX, b"row", 3);
    let other_v5 = versioned_key_in(OTHER_PREFIX, b"row", 5);
    let raw = Bytes::from_static(b"\x02raw");
    let seed = |store: &RocksStore| {
        put_batch(
            store,
            vec![
                (first.clone(), Bytes::from_static(b"first")),
                (raw.clone(), Bytes::from_static(b"raw")),
                (other_v3.clone(), Bytes::from_static(b"v3")),
                (other_v5.clone(), Bytes::from_static(b"v5")),
            ],
        );
    };

    // One request installs a policy for each prefix, and both apply. A key between the two
    // prefixes is under no policy and stays.
    apply_prune(&store, &[drop_all, threshold.clone()]);
    seed(&store);
    store.compact_state();
    assert!(get_value(&store, &first).is_none());
    assert_eq!(get_value(&store, &raw).as_deref(), Some(b"raw".as_slice()));
    assert!(get_value(&store, &other_v3).is_none());
    assert_eq!(
        get_value(&store, &other_v5).as_deref(),
        Some(b"v5".as_slice())
    );

    // The next request repeats only the threshold. The policy it leaves out stops applying,
    // so a row under that prefix survives a compaction, and the threshold still removes its
    // rows.
    apply_prune(&store, &[threshold]);
    seed(&store);
    store.compact_state();
    assert_eq!(
        get_value(&store, &first).as_deref(),
        Some(b"first".as_slice())
    );
    assert!(get_value(&store, &other_v3).is_none());
    assert_eq!(
        get_value(&store, &other_v5).as_deref(),
        Some(b"v5".as_slice())
    );
}

/// A document with no policies leaves none installed. The RPC refuses a request without
/// policies, so only a direct call of the trait passes one.
#[test]
fn prune_document_without_policies_installs_none() {
    let dir = tempdir().expect("tempdir");
    let row = versioned_key(b"row", 1);
    let seed = |store: &RocksStore| {
        put_batch(store, vec![(row.clone(), Bytes::from_static(b"row"))]);
    };
    {
        let store = RocksStore::open(dir.path(), None).expect("open db");
        apply_prune(&store, &[version_policy(RetainPolicy::DropAll)]);
        apply_prune(&store, &[]);
        seed(&store);
        store.compact_state();
        assert_eq!(get_value(&store, &row).as_deref(), Some(b"row".as_slice()));
    }

    // The empty document is what a reopen loads.
    let store = RocksStore::open(dir.path(), None).expect("reopen db");
    seed(&store);
    store.compact_state();
    assert_eq!(get_value(&store, &row).as_deref(), Some(b"row".as_slice()));
}

#[test]
fn prune_policies_survive_reopen() {
    let dir = tempdir().expect("tempdir");
    {
        let store = RocksStore::open(dir.path(), None).expect("open db");
        apply_prune(
            &store,
            &[version_policy(RetainPolicy::GreaterThanOrEqual {
                threshold: 4,
            })],
        );
    }

    // No request reaches the reopened store, and the stored policy still applies.
    let store = RocksStore::open(dir.path(), None).expect("reopen db");
    let v3 = versioned_key(b"row", 3);
    let v5 = versioned_key(b"row", 5);
    put_batch(
        &store,
        vec![
            (v3.clone(), Bytes::from_static(b"v3")),
            (v5.clone(), Bytes::from_static(b"v5")),
        ],
    );
    store.compact_state();
    assert!(get_value(&store, &v3).is_none());
    assert_eq!(get_value(&store, &v5).as_deref(), Some(b"v5".as_slice()));
}

/// A range cursor opened before a compaction prunes its rows still returns them, page after
/// page, while a query that starts after the compaction does not find them.
#[test]
fn range_cursor_keeps_its_rows_across_a_pruning_compaction() {
    let dir = tempdir().expect("tempdir");
    let store = RocksStore::open(dir.path(), None).expect("open db");
    let keys: Vec<Bytes> = (1..=3)
        .map(|version| versioned_key(b"row", version))
        .collect();
    put_batch(
        &store,
        keys.iter()
            .map(|key| (key.clone(), Bytes::from_static(b"value")))
            .collect(),
    );

    let (start, end) = Prefix::from_byte(TEST_PREFIX).bounds();
    let spec = RangeSpec {
        start,
        end,
        limit: usize::MAX,
        mode: RangeMode::Forward,
    };
    let cursor = block_on(store.range(spec.clone())).unwrap().value;
    let first =
        block_on(cursor.next_batch(BatchRequest::new(NonZeroUsize::MIN))).expect("first page");
    assert_eq!(first.items[0].0, keys[0]);
    let cursor = first.next.unwrap();

    apply_prune(&store, &[version_policy(RetainPolicy::DropAll)]);
    store.compact_state();
    assert!(get_value(&store, &keys[1]).is_none());
    let fresh = block_on(store.range(spec)).expect("open scan").value;
    assert!(drain(fresh).is_empty());

    let rest = block_on(cursor.next_batch(BatchRequest::new(NonZeroUsize::MAX)))
        .expect("later pages")
        .items;
    let rest: Vec<&Bytes> = rest.iter().map(|(key, _)| key).collect();
    assert_eq!(rest, [&keys[1], &keys[2]]);
}

/// Writes three versions of one key and returns their keys, in the order a forward scan of
/// the test prefix returns them.
fn put_three_versions(store: &RocksStore) -> Vec<Bytes> {
    let keys: Vec<Bytes> = (1..=3)
        .map(|version| versioned_key(b"row", version))
        .collect();
    put_batch(
        store,
        keys.iter()
            .map(|key| (key.clone(), Bytes::from_static(b"value")))
            .collect(),
    );
    keys
}

/// The keys a cursor returns from here to its end.
fn drain(cursor: impl BatchCursor<Item = RangeRow>) -> Vec<Bytes> {
    let rows = block_on(cursor.next_batch(BatchRequest::new(NonZeroUsize::MAX)))
        .expect("scan")
        .items;
    rows.into_iter().map(|(key, _)| key).collect()
}

/// A range cursor that has not read its first page when a compaction prunes its rows still
/// returns them.
#[test]
fn unread_range_cursor_keeps_its_rows_across_a_pruning_compaction() {
    let dir = tempdir().expect("tempdir");
    let store = RocksStore::open(dir.path(), None).expect("open db");
    let keys = put_three_versions(&store);

    let (start, end) = Prefix::from_byte(TEST_PREFIX).bounds();
    let cursor = block_on(store.range(RangeSpec {
        start,
        end,
        limit: usize::MAX,
        mode: RangeMode::Forward,
    }))
    .expect("open scan")
    .value;
    apply_prune(&store, &[version_policy(RetainPolicy::DropAll)]);
    store.compact_state();
    assert!(get_value(&store, &keys[0]).is_none());

    assert_eq!(drain(cursor), keys);
}

/// The ranges of one RangeMany read the same rows, even when a compaction prunes them after
/// one range has been read and before another is.
#[test]
fn range_many_cursors_keep_their_rows_across_a_pruning_compaction() {
    let dir = tempdir().expect("tempdir");
    let store = RocksStore::open(dir.path(), None).expect("open db");
    let keys = put_three_versions(&store);

    let (start, end) = Prefix::from_byte(TEST_PREFIX).bounds();
    let range = RangeSpec {
        start,
        end,
        limit: usize::MAX,
        mode: RangeMode::Forward,
    };
    let mut cursors = block_on(store.range_many(vec![range.clone(), range]))
        .expect("open scans")
        .value;
    let second = cursors.pop().expect("second cursor");
    let first = cursors.pop().expect("first cursor");
    assert_eq!(drain(first), keys);

    apply_prune(&store, &[version_policy(RetainPolicy::DropAll)]);
    store.compact_state();
    assert!(get_value(&store, &keys[0]).is_none());

    assert_eq!(drain(second), keys);
}
