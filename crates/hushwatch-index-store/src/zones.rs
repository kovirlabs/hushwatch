//! Zone maps: the smallest and largest value of every block of a number
//! column.
//!
//! Alerts arrive in nearly sorted time order, so most blocks lie wholly
//! inside or outside a time range, or wholly inside one bucket of a
//! histogram, and their values need not be read. Nothing here assumes an
//! order: a block that is mixed is read value by value.
//!
//! A segment's columns never change, so a map stays true for as long as the
//! segment exists. Maps are made on first use and kept in memory, up to
//! [`LIMIT`] bytes for the whole process.

use crate::bits::{BLOCK, BLOCK_WORDS, Bits};
use crate::kept::Cache;
use std::ops::RangeInclusive;
use std::sync::{Arc, Mutex, PoisonError};
use tantivy::columnar::{Column, ColumnIndex};
use tantivy::index::SegmentId;

/// Most bytes kept. One time field takes 16 bytes for 256 documents.
const LIMIT: usize = 8 << 20;
/// Smaller segments are read whole; that is as fast.
const MIN_DOCS: u32 = 4 * BLOCK;

/// Smallest and largest value of each block.
pub type Zones = Vec<(i64, i64)>;

static CACHE: Mutex<Option<Cache<Zones>>> = Mutex::new(None);

fn make(c: &Column<i64>) -> Zones {
    let n = c.num_docs();
    let mut buf = [0i64; BLOCK as usize];
    (0..n)
        .step_by(BLOCK as usize)
        .map(|from| {
            let v = &mut buf[..(n - from).min(BLOCK) as usize];
            c.values.get_range(u64::from(from), v);
            v.iter()
                .fold((i64::MAX, i64::MIN), |(a, b), x| (a.min(*x), b.max(*x)))
        })
        .collect()
}

/// The zone map of a column with one value for every document; `None` for
/// any other column and for small ones.
pub fn of(id: SegmentId, path: &str, c: &Column<i64>) -> Option<Arc<Zones>> {
    if !matches!(c.index, ColumnIndex::Full) || c.num_docs() < MIN_DOCS {
        return None;
    }
    let lock = || CACHE.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(z) = lock().get_or_insert_default().get(id, path) {
        return Some(z);
    }
    // Made without the lock. Two searches may do it at once; both are right.
    let z = Arc::new(make(c));
    let bytes = z.len() * size_of::<(i64, i64)>();
    lock()
        .get_or_insert_default()
        .put(id, path, z.clone(), bytes, LIMIT);
    Some(z)
}

/// Adds the documents with a value in `r`, for a column that has a value for
/// every document.
pub fn in_range(c: &Column<i64>, zones: Option<&Zones>, r: &RangeInclusive<i64>, b: &mut Bits) {
    let n = c.num_docs();
    let mut buf = [0i64; BLOCK as usize];
    for (i, from) in (0..n).step_by(BLOCK as usize).enumerate() {
        let len = (n - from).min(BLOCK) as usize;
        if let Some((min, max)) = zones.map(|z| z[i]) {
            if max < *r.start() || min > *r.end() {
                continue;
            }
            if min >= *r.start() && max <= *r.end() {
                b.set_block(i, len);
                continue;
            }
        }
        let v = &mut buf[..len];
        c.values.get_range(u64::from(from), v);
        let mut w = [0u64; BLOCK_WORDS];
        for (w, v) in w.iter_mut().zip(v.chunks(64)) {
            for (j, x) in v.iter().enumerate() {
                *w |= u64::from(*r.start() <= *x && *x <= *r.end()) << j;
            }
        }
        b.or_block(i, &w);
    }
}
