use exoware_server::{BatchRequest, RangeRow};
use std::vec::IntoIter;

/// Take a page without consuming the first row of the next page.
pub fn take_rows(rows: &mut IntoIter<RangeRow>, request: BatchRequest) -> Vec<RangeRow> {
    let mut count = request.max_items.get().min(rows.len());
    if let Some(mut remaining) = request.target_bytes {
        for (i, (key, value)) in rows.as_slice()[..count].iter().enumerate() {
            let bytes = key.len() + value.len();
            if bytes > remaining {
                count = i.max(1);
                break;
            }
            remaining -= bytes;
        }
    }
    rows.take(count).collect()
}
