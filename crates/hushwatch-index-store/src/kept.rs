//! What was worked out from a segment's columns and is kept in memory.
//!
//! A segment's columns never change, so what follows from them alone stays
//! true for as long as the segment exists. A merge makes a new segment with a
//! new id. What belongs to segments that are gone is dropped in time, as what
//! was not used for longest goes first.

use std::collections::HashMap;
use std::sync::Arc;
use tantivy::index::SegmentId;

struct Kept<T> {
    value: Arc<T>,
    bytes: usize,
    used: u64,
}

pub struct Cache<T> {
    /// By segment, then by the path of the field.
    map: HashMap<SegmentId, HashMap<String, Kept<T>>>,
    bytes: usize,
    clock: u64,
}

impl<T> Default for Cache<T> {
    fn default() -> Self {
        Cache {
            map: HashMap::new(),
            bytes: 0,
            clock: 0,
        }
    }
}

impl<T> Cache<T> {
    pub fn get(&mut self, id: SegmentId, path: &str) -> Option<Arc<T>> {
        self.clock += 1;
        let k = self.map.get_mut(&id)?.get_mut(path)?;
        k.used = self.clock;
        Some(k.value.clone())
    }

    /// Bytes in use, and for how many entries.
    pub fn size(&self) -> (usize, usize) {
        (self.bytes, self.map.values().map(HashMap::len).sum())
    }

    /// Keeps `value`, which takes `bytes`, unless that alone is over `limit`.
    pub fn put(&mut self, id: SegmentId, path: &str, value: Arc<T>, bytes: usize, limit: usize) {
        // The tables around an entry, roughly.
        let bytes = bytes + path.len() + 160;
        if bytes > limit {
            return;
        }
        if self.bytes + bytes > limit {
            // Drop the least recently used until there is room to spare, so
            // that this is not done for every new segment.
            let mut all: Vec<(u64, SegmentId, String)> = self
                .map
                .iter()
                .flat_map(|(id, m)| m.iter().map(|(p, k)| (k.used, *id, p.clone())))
                .collect();
            all.sort_unstable_by_key(|x| x.0);
            for (_, id, p) in all {
                if self.bytes + bytes <= limit - limit / 8 {
                    break;
                }
                if let Some(m) = self.map.get_mut(&id) {
                    if let Some(k) = m.remove(&p) {
                        self.bytes -= k.bytes;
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
            .insert(path.into(), Kept { value, bytes, used });
        self.bytes += bytes;
        if let Some(k) = old {
            self.bytes -= k.bytes;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cache_stays_within_its_limit() {
        let mut c = Cache::default();
        let one = 1600 + 1 + 160;
        let put = |c: &mut Cache<()>, id, limit| c.put(id, "t", Arc::new(()), 1600, limit);
        let ids: Vec<SegmentId> = (0..50).map(|_| SegmentId::generate_random()).collect();
        for id in &ids {
            put(&mut c, *id, one * 10);
            // The first stays in use.
            assert!(c.get(ids[0], "t").is_some());
            assert!(c.bytes <= one * 10);
        }
        let kept = c.size().1;
        assert_eq!(c.bytes, kept * one);
        assert!(c.get(ids[1], "t").is_none() && c.get(ids[49], "t").is_some());
        // The same again replaces; one too large is not kept.
        put(&mut c, ids[49], one * 10);
        assert_eq!(c.bytes, kept * one);
        put(&mut c, ids[2], one - 1);
        assert!(c.get(ids[2], "t").is_none());
    }
}
