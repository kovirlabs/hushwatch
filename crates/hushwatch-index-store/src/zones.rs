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
use std::collections::HashMap;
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

struct Kept {
    zones: Arc<Zones>,
    used: u64,
}

#[derive(Default)]
struct Cache {
    /// By segment, then by the path of the field.
    map: HashMap<SegmentId, HashMap<String, Kept>>,
    bytes: usize,
    clock: u64,
}

fn size(path: &str, z: &Zones) -> usize {
    // The tables around an entry, roughly.
    path.len() + z.len() * size_of::<(i64, i64)>() + 160
}

impl Cache {
    fn get(&mut self, id: SegmentId, path: &str) -> Option<Arc<Zones>> {
        self.clock += 1;
        let k = self.map.get_mut(&id)?.get_mut(path)?;
        k.used = self.clock;
        Some(k.zones.clone())
    }

    fn put(&mut self, id: SegmentId, path: &str, zones: Arc<Zones>, limit: usize) {
        let n = size(path, &zones);
        if n > limit {
            return;
        }
        if self.bytes + n > limit {
            // Drop the least recently used until there is room to spare, so
            // that this is not done for every new segment.
            let mut all: Vec<(u64, SegmentId, String)> = self
                .map
                .iter()
                .flat_map(|(id, m)| m.iter().map(|(p, k)| (k.used, *id, p.clone())))
                .collect();
            all.sort_unstable_by_key(|x| x.0);
            for (_, id, p) in all {
                if self.bytes + n <= limit - limit / 8 {
                    break;
                }
                if let Some(m) = self.map.get_mut(&id) {
                    if let Some(k) = m.remove(&p) {
                        self.bytes -= size(&p, &k.zones);
                    }
                    if m.is_empty() {
                        self.map.remove(&id);
                    }
                }
            }
        }
        self.clock += 1;
        let used = self.clock;
        let old = self
            .map
            .entry(id)
            .or_default()
            .insert(path.into(), Kept { zones, used });
        self.bytes += n;
        if let Some(k) = old {
            self.bytes -= size(path, &k.zones);
        }
    }
}

static CACHE: Mutex<Option<Cache>> = Mutex::new(None);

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
    lock()
        .get_or_insert_default()
        .put(id, path, z.clone(), LIMIT);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cache_stays_within_its_limit() {
        let mut c = Cache::default();
        let z = Arc::new(vec![(0, 0); 100]);
        let one = size("t", &z);
        let ids: Vec<SegmentId> = (0..50).map(|_| SegmentId::generate_random()).collect();
        for id in &ids {
            c.put(*id, "t", z.clone(), one * 10);
            // The first stays in use.
            assert!(c.get(ids[0], "t").is_some());
            assert!(c.bytes <= one * 10);
        }
        let kept: usize = c.map.values().map(HashMap::len).sum();
        assert_eq!(c.bytes, kept * one);
        assert!(c.get(ids[1], "t").is_none() && c.get(ids[49], "t").is_some());
        // The same again replaces; one too large is not kept.
        c.put(ids[49], "t", z.clone(), one * 10);
        assert_eq!(c.bytes, kept * one);
        c.put(ids[2], "t", z, one - 1);
        assert!(c.get(ids[2], "t").is_none());
    }
}
