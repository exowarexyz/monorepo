#[path = "../benches/support/mod.rs"]
mod support;

use bytes::Bytes;
use exoware_server::BatchRequest;
use std::num::NonZeroUsize;
use support::take_rows;

#[test]
fn benchmark_cursors_obey_both_limits_without_losing_rows() {
    let row = |key, value| (Bytes::from_static(key), Bytes::from_static(value));
    let rows = vec![
        row(b"a", b"1"),
        row(b"bb", b"22"),
        row(b"c", b"3"),
        row(b"d", b"4"),
        row(b"e", b"5"),
    ];
    let mut cursor = rows.clone().into_iter();
    let request = BatchRequest::new(NonZeroUsize::new(5).unwrap());
    assert_eq!(
        take_rows(&mut cursor, request.with_target_bytes(5)),
        rows[..1]
    );
    assert_eq!(
        take_rows(&mut cursor, request.with_target_bytes(0)),
        rows[1..2]
    );
    let one = BatchRequest::new(NonZeroUsize::MIN);
    assert_eq!(
        take_rows(&mut cursor, one.with_target_bytes(10)),
        rows[2..3]
    );
    assert_eq!(
        take_rows(&mut cursor, request.with_target_bytes(4)),
        rows[3..]
    );
    assert!(take_rows(&mut cursor, request).is_empty());
}
