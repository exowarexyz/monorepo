//! Contract tests for store capabilities (RocksDB simulator).

use bytes::Bytes;
use exoware_server::{GetManyScan, Query, RangeScan, ScanRange, Sequence};
use exoware_simulator::RocksStore;
use std::{future::Future, num::NonZeroUsize};
use tempfile::tempdir;

fn block_on<T>(future: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(future)
}

fn put_batch(store: &RocksStore, kvs: Vec<(Bytes, Bytes)>) -> u64 {
    block_on(store.put_batch(kvs)).expect("put_batch")
}

fn seed_abc(store: &RocksStore) {
    put_batch(
        store,
        vec![
            (Bytes::from_static(b"a"), Bytes::from_static(b"1")),
            (Bytes::from_static(b"b"), Bytes::from_static(b"2")),
            (Bytes::from_static(b"c"), Bytes::from_static(b"3")),
        ],
    );
}

fn keys(rows: &[(Bytes, Bytes)]) -> Vec<&[u8]> {
    rows.iter().map(|(k, _)| k.as_ref()).collect()
}

fn scan(
    store: &RocksStore,
    start: &[u8],
    end: &[u8],
    limit: usize,
    forward: bool,
) -> Vec<(Bytes, Bytes)> {
    let cursor = block_on(store.range_scan(
        Bytes::copy_from_slice(start),
        Bytes::copy_from_slice(end),
        limit,
        forward,
    ))
    .expect("open scan")
    .scan;
    drain(cursor, NonZeroUsize::MAX)
}

fn get_value(store: &RocksStore, key: &[u8]) -> Option<Bytes> {
    block_on(store.get(Bytes::copy_from_slice(key)))
        .expect("get")
        .value
}

fn drain_get_many(
    mut cursor: impl GetManyScan,
    max_items: NonZeroUsize,
) -> Vec<(Bytes, Option<Bytes>)> {
    let mut entries = Vec::new();
    loop {
        let batch = block_on(cursor.next_batch(max_items)).expect("get_many page");
        if batch.entries.is_empty() {
            break;
        }
        entries.extend(batch.entries);
    }
    entries
}

fn get_many_values(store: &RocksStore, keys: &[&[u8]]) -> Vec<(Bytes, Option<Bytes>)> {
    let keys = keys.iter().map(|key| Bytes::copy_from_slice(key)).collect();
    let result = block_on(store.get_many(keys)).expect("get_many");
    drain_get_many(result.scan, NonZeroUsize::MAX)
}

// -- get --

#[test]
fn get_returns_none_for_missing_key() {
    let dir = tempdir().expect("tempdir");
    let store = RocksStore::open(dir.path(), None).expect("open db");
    assert!(get_value(&store, b"missing").is_none());
}

#[test]
fn get_returns_value_after_put() {
    let dir = tempdir().expect("tempdir");
    let store = RocksStore::open(dir.path(), None).expect("open db");
    put_batch(
        &store,
        vec![(Bytes::from_static(b"k"), Bytes::from_static(b"v"))],
    );
    assert_eq!(get_value(&store, b"k").as_deref(), Some(b"v".as_slice()));
}

// -- put_batch / sequence --

#[test]
fn put_batch_returns_monotonic_sequence_numbers() {
    let dir = tempdir().expect("tempdir");
    let store = RocksStore::open(dir.path(), None).expect("open db");
    let s1 = put_batch(
        &store,
        vec![(Bytes::from_static(b"a"), Bytes::from_static(b"1"))],
    );
    let s2 = put_batch(
        &store,
        vec![(Bytes::from_static(b"b"), Bytes::from_static(b"2"))],
    );
    assert_eq!(s1, 1);
    assert_eq!(s2, 2);
    assert_eq!(store.current_sequence(), 2);
}

#[test]
fn sequence_persists_across_reopen() {
    let dir = tempdir().expect("tempdir");
    let store = RocksStore::open(dir.path(), None).expect("open db");
    put_batch(
        &store,
        vec![(Bytes::from_static(b"a"), Bytes::from_static(b"1"))],
    );
    put_batch(
        &store,
        vec![(Bytes::from_static(b"b"), Bytes::from_static(b"2"))],
    );
    drop(store);

    let reopened = RocksStore::open(dir.path(), None).expect("reopen db");
    assert_eq!(reopened.current_sequence(), 2);
    let s3 = put_batch(
        &reopened,
        vec![(Bytes::from_static(b"c"), Bytes::from_static(b"3"))],
    );
    assert_eq!(s3, 3);
}

// -- forward range_scan --

#[test]
fn range_scan_inclusive_end_includes_end_key() {
    let dir = tempdir().expect("tempdir");
    let store = RocksStore::open(dir.path(), None).expect("open db");
    seed_abc(&store);

    let rows = scan(&store, b"a", b"c", usize::MAX, true);
    assert_eq!(keys(&rows), vec![b"a".as_slice(), b"b", b"c"]);
}

#[test]
fn range_scan_empty_end_is_unbounded_above() {
    let dir = tempdir().expect("tempdir");
    let store = RocksStore::open(dir.path(), None).expect("open db");
    put_batch(
        &store,
        vec![
            (Bytes::from_static(b"m"), Bytes::from_static(b"x")),
            (Bytes::from_static(b"z"), Bytes::from_static(b"y")),
        ],
    );

    let rows = scan(&store, b"m", b"", usize::MAX, true);
    assert_eq!(rows.len(), 2);
}

#[test]
fn range_scan_forward_respects_limit() {
    let dir = tempdir().expect("tempdir");
    let store = RocksStore::open(dir.path(), None).expect("open db");
    seed_abc(&store);

    let rows = scan(&store, b"a", b"c", 2, true);
    assert_eq!(keys(&rows), vec![b"a".as_slice(), b"b"]);
}

#[test]
fn range_scan_returns_empty_when_no_keys_match() {
    let dir = tempdir().expect("tempdir");
    let store = RocksStore::open(dir.path(), None).expect("open db");
    seed_abc(&store);

    let rows = scan(&store, b"d", b"f", usize::MAX, true);
    assert!(rows.is_empty());
}

#[test]
fn range_scan_limit_zero_returns_empty() {
    let dir = tempdir().expect("tempdir");
    let store = RocksStore::open(dir.path(), None).expect("open db");
    seed_abc(&store);

    let rows = scan(&store, b"a", b"c", 0, true);
    assert!(rows.is_empty());
}

// -- reverse range_scan --

#[test]
fn range_scan_reverse_returns_descending_order() {
    let dir = tempdir().expect("tempdir");
    let store = RocksStore::open(dir.path(), None).expect("open db");
    seed_abc(&store);

    let rows = scan(&store, b"a", b"c", usize::MAX, false);
    assert_eq!(keys(&rows), vec![b"c".as_slice(), b"b", b"a"]);
}

#[test]
fn range_scan_reverse_respects_limit() {
    let dir = tempdir().expect("tempdir");
    let store = RocksStore::open(dir.path(), None).expect("open db");
    seed_abc(&store);

    let rows = scan(&store, b"a", b"c", 2, false);
    assert_eq!(keys(&rows), vec![b"c".as_slice(), b"b"]);
}

#[test]
fn range_scan_reverse_unbounded_end() {
    let dir = tempdir().expect("tempdir");
    let store = RocksStore::open(dir.path(), None).expect("open db");
    seed_abc(&store);

    let rows = scan(&store, b"a", b"", usize::MAX, false);
    assert_eq!(keys(&rows), vec![b"c".as_slice(), b"b", b"a"]);
}

#[test]
fn range_scan_single_key() {
    let dir = tempdir().expect("tempdir");
    let store = RocksStore::open(dir.path(), None).expect("open db");
    seed_abc(&store);

    let rows = scan(&store, b"b", b"b", usize::MAX, true);
    assert_eq!(keys(&rows), vec![b"b".as_slice()]);
}

// -- get_many --

#[test]
fn get_many_returns_found_and_missing() {
    let dir = tempdir().expect("tempdir");
    let store = RocksStore::open(dir.path(), None).expect("open db");
    seed_abc(&store);

    let results = get_many_values(&store, &[b"a", b"missing", b"c"]);
    assert_eq!(results.len(), 3);
    assert_eq!(
        results[0],
        (Bytes::from_static(b"a"), Some(Bytes::from_static(b"1")))
    );
    assert_eq!(results[1], (Bytes::from_static(b"missing"), None));
    assert_eq!(
        results[2],
        (Bytes::from_static(b"c"), Some(Bytes::from_static(b"3")))
    );
}

#[test]
fn snapshot_sequence_and_rows_survive_writes_between_pages() {
    for forward in [true, false] {
        let dir = tempdir().expect("tempdir");
        let store = RocksStore::open(dir.path(), None).expect("open db");
        seed_abc(&store);
        let before = store.current_sequence();
        let result = block_on(store.range_scan(Bytes::new(), Bytes::new(), usize::MAX, forward))
            .expect("scan");
        assert_eq!(result.sequence_number, before);
        let mut cursor = result.scan;
        let first = block_on(cursor.next_batch(NonZeroUsize::MIN)).expect("first page");
        let later = put_batch(
            &store,
            vec![
                (Bytes::from_static(b"b"), Bytes::from_static(b"changed")),
                (Bytes::from_static(b"bb"), Bytes::from_static(b"new")),
            ],
        );
        assert!(later > before);
        let rest =
            block_on(cursor.next_batch(NonZeroUsize::new(10).unwrap())).expect("remaining page");
        let mut all = first.rows;
        all.extend(rest.rows);
        if forward {
            assert_eq!(keys(&all), vec![b"a".as_slice(), b"b", b"c"]);
            assert_eq!(all[1].1, Bytes::from_static(b"2"));
        } else {
            assert_eq!(keys(&all), vec![b"c".as_slice(), b"b", b"a"]);
            assert_eq!(all[1].1, Bytes::from_static(b"2"));
        }
        assert!(block_on(cursor.next_batch(NonZeroUsize::new(10).unwrap()))
            .expect("end")
            .rows
            .is_empty());
    }
}

#[test]
fn empty_queries_report_snapshot_sequence() {
    let dir = tempdir().expect("tempdir");
    let store = RocksStore::open(dir.path(), None).expect("open db");
    for expected in [0, 1] {
        if expected == 1 {
            seed_abc(&store);
        }
        let missing = block_on(store.get(Bytes::from_static(b"missing"))).expect("missing");
        assert!(missing.value.is_none());
        assert_eq!(missing.sequence_number, expected);
        let mut empty = block_on(store.get_many(Vec::new())).expect("empty get_many");
        assert_eq!(empty.sequence_number, expected);
        assert!(block_on(empty.scan.next_batch(NonZeroUsize::MIN))
            .expect("empty get_many page")
            .entries
            .is_empty());
        let result =
            block_on(store.range_scan(Bytes::new(), Bytes::new(), 0, true)).expect("empty scan");
        assert_eq!(result.sequence_number, expected);
        let mut scan = result.scan;
        assert!(block_on(scan.next_batch(NonZeroUsize::MIN))
            .expect("page")
            .rows
            .is_empty());
    }
}

#[test]
fn get_many_values_match_their_batch_sequence_during_commits() {
    let dir = tempdir().expect("tempdir");
    let store = RocksStore::open(dir.path(), None).expect("open db");
    let writer = store.clone();
    let done = std::thread::spawn(move || {
        for sequence in 1u64..=40 {
            let value = Bytes::copy_from_slice(&sequence.to_be_bytes());
            assert_eq!(
                put_batch(
                    &writer,
                    vec![
                        (Bytes::from_static(b"a"), value.clone()),
                        (Bytes::from_static(b"b"), value)
                    ]
                ),
                sequence
            );
        }
    });
    for _ in 0..200 {
        let result =
            block_on(store.get_many(vec![Bytes::from_static(b"a"), Bytes::from_static(b"b")]))
                .expect("get_many");
        let expected = (result.sequence_number != 0)
            .then(|| Bytes::copy_from_slice(&result.sequence_number.to_be_bytes()));
        let entries = drain_get_many(result.scan, NonZeroUsize::MIN);
        assert_eq!(entries[0].1, expected);
        assert_eq!(entries[1].1, expected);
    }
    done.join().expect("writer");
}

#[test]
fn get_many_byte_target_preserves_entries_and_snapshot_across_pages() {
    let dir = tempdir().expect("tempdir");
    let store = RocksStore::open(dir.path(), None).expect("open db");
    seed_abc(&store); // Each key/value pair is two bytes.
    for (target, expected) in [
        (0, vec![1, 1, 1]),
        (1, vec![1, 1, 1]),
        (3, vec![1, 1, 1]),
        (4, vec![2, 1]),
    ] {
        let mut cursor = block_on(store.get_many(vec![
            Bytes::from_static(b"c"),
            Bytes::from_static(b"a"),
            Bytes::from_static(b"b"),
        ]))
        .expect("get_many")
        .scan;
        // Overwriting after opening the cursor must not affect later pages.
        put_batch(
            &store,
            vec![(Bytes::from_static(b"b"), Bytes::from_static(b"changed"))],
        );
        let mut entries = Vec::new();
        for size in expected {
            let page = block_on(cursor.next_batch_bounded(NonZeroUsize::new(100).unwrap(), target))
                .expect("page");
            assert_eq!(page.entries.len(), size);
            entries.extend(page.entries);
        }
        assert_eq!(
            entries,
            vec![
                (Bytes::from_static(b"c"), Some(Bytes::from_static(b"3"))),
                (Bytes::from_static(b"a"), Some(Bytes::from_static(b"1"))),
                (Bytes::from_static(b"b"), Some(Bytes::from_static(b"2"))),
            ]
        );
        assert!(
            block_on(cursor.next_batch_bounded(NonZeroUsize::new(100).unwrap(), target))
                .expect("eof")
                .entries
                .is_empty()
        );
        // Restore b=2 for the next target iteration.
        put_batch(
            &store,
            vec![(Bytes::from_static(b"b"), Bytes::from_static(b"2"))],
        );
    }
}

// -- range_scan_many --

fn scan_range(start: &[u8], end: &[u8], limit: usize, forward: bool) -> ScanRange {
    ScanRange {
        start: Bytes::copy_from_slice(start),
        end: Bytes::copy_from_slice(end),
        limit,
        forward,
    }
}

/// Reads a cursor to its end, `max_items` rows per pull.
fn drain(mut cursor: impl RangeScan, max_items: NonZeroUsize) -> Vec<(Bytes, Bytes)> {
    let mut rows = Vec::new();
    loop {
        let batch = block_on(cursor.next_batch(max_items)).expect("scan");
        if batch.rows.is_empty() {
            break;
        }
        rows.extend(batch.rows);
    }
    rows
}

#[test]
fn range_scan_many_honors_each_range() {
    let dir = tempdir().expect("tempdir");
    let store = RocksStore::open(dir.path(), None).expect("open db");
    seed_abc(&store);
    let result = block_on(store.range_scan_many(vec![
        scan_range(b"a", b"b", usize::MAX, true),
        scan_range(b"a", b"c", 2, false),
        scan_range(b"x", b"z", usize::MAX, true),
        scan_range(b"b", b"", usize::MAX, true),
        scan_range(b"a", b"c", 0, true),
    ]))
    .expect("open scans");
    let rows = result
        .scans
        .into_iter()
        .map(|cursor| drain(cursor, NonZeroUsize::MIN))
        .collect::<Vec<_>>();
    assert_eq!(keys(&rows[0]), [b"a".as_slice(), b"b"]);
    assert_eq!(keys(&rows[1]), [b"c".as_slice(), b"b"]);
    assert!(rows[2].is_empty());
    assert_eq!(keys(&rows[3]), [b"b".as_slice(), b"c"]);
    assert!(rows[4].is_empty());
}

#[test]
fn range_scan_many_byte_target_preserves_rows_across_pages() {
    let dir = tempdir().unwrap();
    let store = RocksStore::open(dir.path(), None).unwrap();
    seed_abc(&store); // Each key/value pair is two bytes.
    for (target, expected) in [(1, vec![1, 1, 1]), (3, vec![1, 1, 1]), (4, vec![2, 1])] {
        let mut result =
            block_on(store.range_scan_many(vec![scan_range(b"a", b"c", 3, true)])).unwrap();
        let mut cursor = result.scans.pop().unwrap();
        let mut rows = Vec::new();
        for size in expected {
            let page = block_on(cursor.next_batch_bounded(NonZeroUsize::new(100).unwrap(), target))
                .unwrap();
            assert_eq!(page.rows.len(), size);
            rows.extend(page.rows);
        }
        assert_eq!(keys(&rows), [b"a", b"b", b"c"]);
        assert!(
            block_on(cursor.next_batch_bounded(NonZeroUsize::new(100).unwrap(), target))
                .unwrap()
                .rows
                .is_empty()
        );
    }
}

#[test]
fn range_scan_many_reads_every_range_from_one_snapshot() {
    let dir = tempdir().expect("tempdir");
    let store = RocksStore::open(dir.path(), None).expect("open db");
    seed_abc(&store);
    let opened_at = store.current_sequence();
    let result = block_on(store.range_scan_many(vec![
        scan_range(b"a", b"b", usize::MAX, true),
        scan_range(b"b", b"", usize::MAX, false),
    ]))
    .expect("open scans");
    assert_eq!(result.sequence_number, opened_at);

    // Cursors open their iterators lazily, but still read the state they were opened at.
    put_batch(
        &store,
        vec![
            (Bytes::from_static(b"b"), Bytes::from_static(b"changed")),
            (Bytes::from_static(b"d"), Bytes::from_static(b"4")),
        ],
    );
    let rows = result
        .scans
        .into_iter()
        .map(|cursor| drain(cursor, NonZeroUsize::MIN))
        .collect::<Vec<_>>();
    assert_eq!(
        rows[0][1],
        (Bytes::from_static(b"b"), Bytes::from_static(b"2"))
    );
    assert_eq!(keys(&rows[1]), [b"c".as_slice(), b"b"]);
    assert_eq!(rows[1][1].1, Bytes::from_static(b"2"));
}
