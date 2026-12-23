//! Sliding windows over event time.
//!
//! [`Distinct`] answers one question: how many different values did this
//! key have in the last so many seconds? Time is the events' own, so the
//! same input always gives the same answer. The caller has to make sure that
//! no event is dated ahead of the others: it would make them late.
//!
//! Memory is bounded; whatever a bound throws away is counted in [`Lost`].
//! When there are too many keys, those whose window has passed go first, then
//! those with the fewest values. A flood of new keys therefore pushes out
//! other keys of its own kind, and not one that is close to a threshold.

#![forbid(unsafe_code)]

use std::collections::{BTreeSet, HashMap};
use std::hash::Hash;

/// What the bounds cost. A window with losses may count too few.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Lost {
    /// Events older than the window when they arrived.
    pub late: u64,
    /// Values dropped because one key had too many.
    pub values: u64,
    /// Keys dropped, with their values, because there was too much.
    pub keys: u64,
    /// Values counted without their evidence, for lack of room.
    pub evidence: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub keys: usize,
    /// Values of one key.
    pub values: usize,
    /// Values of all keys together.
    pub total: usize,
    /// Values of one key that keep their evidence.
    pub evidence: usize,
    /// Bytes of evidence of all keys together.
    pub bytes: usize,
}

/// Evidence that knows how much memory it takes.
pub trait Weigh {
    fn bytes(&self) -> usize;
}

impl<T: AsRef<str>> Weigh for T {
    fn bytes(&self) -> usize {
        self.as_ref().len()
    }
}

struct Seen<E> {
    ts: i64,
    evidence: Option<E>,
}

struct Slot<V, E> {
    newest: i64,
    seen: HashMap<V, Seen<E>>,
    by_time: BTreeSet<(i64, V)>,
    /// Values that have evidence, and its size.
    shown: usize,
    bytes: usize,
}

/// Different values per key within a window, with the evidence of the last
/// time each was seen.
pub struct Distinct<K, V, E> {
    window: i64,
    max: Limits,
    slots: HashMap<K, Slot<V, E>>,
    /// Keys by the time of their newest event.
    quiet: BTreeSet<(i64, K)>,
    /// Keys by their number of values, then by time.
    small: BTreeSet<(usize, i64, K)>,
    total: usize,
    bytes: usize,
    pub lost: Lost,
}

impl<K, V, E> Distinct<K, V, E>
where
    K: Clone + Eq + Hash + Ord,
    V: Clone + Eq + Hash + Ord,
    E: Weigh,
{
    /// `window` is in the unit of the timestamps.
    pub fn new(window: i64, max: Limits) -> Self {
        Distinct {
            window,
            max: Limits {
                keys: max.keys.max(1),
                values: max.values.max(1),
                total: max.total.max(1),
                ..max
            },
            slots: HashMap::new(),
            quiet: BTreeSet::new(),
            small: BTreeSet::new(),
            total: 0,
            bytes: 0,
            lost: Lost::default(),
        }
    }

    /// Records a value and returns how many different ones the key has had
    /// in the window that ends at its newest event.
    pub fn add(&mut self, key: &K, ts: i64, value: V, evidence: E) -> usize {
        let newest = self.slots.get(key).map_or(ts, |s| s.newest.max(ts));
        let start = newest.saturating_sub(self.window);
        if ts <= start {
            self.lost.late += 1;
            return self.slots.get(key).map_or(0, |s| s.seen.len());
        }
        if !self.slots.contains_key(key) && self.slots.len() >= self.max.keys {
            self.make_room(ts, key);
        }
        let need = evidence.bytes();
        while self.bytes.saturating_add(need) > self.max.bytes && self.drop_passed(ts, key) {}

        let mut s = self.take(key).unwrap_or_else(|| Slot {
            newest,
            seen: HashMap::new(),
            by_time: BTreeSet::new(),
            shown: 0,
            bytes: 0,
        });
        s.newest = newest;
        if s.seen.get(&value).is_none_or(|old| old.ts <= ts) {
            forget(&mut s, &value);
            let evidence = if s.shown >= self.max.evidence {
                None
            } else if self.bytes + s.bytes + need > self.max.bytes {
                self.lost.evidence += 1;
                None
            } else {
                Some(evidence)
            };
            if evidence.is_some() {
                s.shown += 1;
                s.bytes += need;
            }
            s.by_time.insert((ts, value.clone()));
            s.seen.insert(value, Seen { ts, evidence });
        }
        while let Some((t, v)) = s.by_time.first() {
            let passed = *t <= start;
            if !passed && s.seen.len() <= self.max.values {
                break;
            }
            let v = v.clone();
            forget(&mut s, &v);
            self.lost.values += u64::from(!passed);
        }
        self.put(key, s);
        while self.total > self.max.total && self.make_room(ts, key) {}
        while self.total > self.max.total {
            // Only this key is left.
            let Some(mut s) = self.take(key) else { break };
            if let Some((_, v)) = s.by_time.first().cloned() {
                forget(&mut s, &v);
                self.lost.values += 1;
            }
            self.put(key, s);
        }
        self.slots.get(key).map_or(0, |s| s.seen.len())
    }

    fn take(&mut self, key: &K) -> Option<Slot<V, E>> {
        let s = self.slots.remove(key)?;
        self.quiet.remove(&(s.newest, key.clone()));
        self.small.remove(&(s.seen.len(), s.newest, key.clone()));
        self.total -= s.seen.len();
        self.bytes -= s.bytes;
        Some(s)
    }

    fn put(&mut self, key: &K, s: Slot<V, E>) {
        self.quiet.insert((s.newest, key.clone()));
        self.small.insert((s.seen.len(), s.newest, key.clone()));
        self.total += s.seen.len();
        self.bytes += s.bytes;
        self.slots.insert(key.clone(), s);
    }

    /// Drops the quietest key if its window has passed. That loses nothing.
    fn drop_passed(&mut self, ts: i64, except: &K) -> bool {
        let old = self.quiet.iter().find(|(_, k)| k != except);
        match old.cloned() {
            Some((t, k)) if t <= ts.saturating_sub(self.window) => self.take(&k).is_some(),
            _ => false,
        }
    }

    fn make_room(&mut self, ts: i64, except: &K) -> bool {
        if self.drop_passed(ts, except) {
            return true;
        }
        let least = self.small.iter().find(|(_, _, k)| k != except);
        let Some((_, _, k)) = least.cloned() else {
            return false;
        };
        self.lost.keys += 1;
        self.take(&k).is_some()
    }

    /// The values of a key now in the window, oldest first, with time and
    /// evidence.
    pub fn values(&self, key: &K) -> Vec<(&V, i64, Option<&E>)> {
        let Some(s) = self.slots.get(key) else {
            return vec![];
        };
        s.by_time
            .iter()
            .filter_map(|(t, v)| Some((v, *t, s.seen.get(v)?.evidence.as_ref())))
            .collect()
    }

    pub fn keys(&self) -> usize {
        self.slots.len()
    }

    /// Values of all keys, and bytes of their evidence.
    pub fn held(&self) -> (usize, usize) {
        (self.total, self.bytes)
    }
}

fn forget<V: Clone + Eq + Hash + Ord, E: Weigh>(s: &mut Slot<V, E>, value: &V) {
    if let Some(old) = s.seen.remove(value) {
        s.by_time.remove(&(old.ts, value.clone()));
        if let Some(e) = old.evidence {
            s.shown -= 1;
            s.bytes -= e.bytes();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn max(keys: usize, values: usize) -> Limits {
        Limits {
            keys,
            values,
            total: 1_000_000,
            evidence: 1000,
            bytes: 1 << 20,
        }
    }

    #[test]
    fn counts_different_values_in_the_window() {
        let mut w = Distinct::new(10, max(100, 100));
        assert_eq!(w.add(&"a", 100, 1, "x"), 1);
        assert_eq!(w.add(&"a", 101, 1, "y"), 1);
        assert_eq!(w.add(&"a", 105, 2, "z"), 2);
        assert_eq!(w.add(&"b", 105, 9, "z"), 1);
        // 1 was last seen at 101, so it is still inside at 110 and not at 111.
        assert_eq!(w.add(&"a", 110, 3, "z"), 3);
        assert_eq!(w.add(&"a", 111, 3, "z"), 2);
        assert_eq!(
            w.values(&"a").iter().map(|v| *v.0).collect::<Vec<_>>(),
            [2, 3]
        );
        assert_eq!(w.lost, Lost::default());
    }

    #[test]
    fn order_of_arrival_within_the_window_does_not_matter() {
        let mut w = Distinct::new(10, max(100, 100));
        w.add(&1, 100, "b", "");
        assert_eq!(w.add(&1, 95, "a", ""), 2);
        assert_eq!(w.add(&1, 90, "c", ""), 2);
        assert_eq!(w.lost.late, 1);
        // An older sighting does not make a value look older.
        w.add(&1, 92, "b", "");
        assert_eq!(w.values(&1).last().map(|v| v.1), Some(100));
    }

    #[test]
    fn memory_is_bounded_and_losses_are_counted() {
        let mut w = Distinct::new(1000, max(10, 5));
        for v in 0..100 {
            w.add(&0, v, v, "");
        }
        assert_eq!((w.values(&0).len(), w.lost.values), (5, 95));
        for k in 1..100 {
            w.add(&k, 100 + k, 0, "");
        }
        assert_eq!((w.keys(), w.lost.keys), (10, 90));
        // Dropping a key whose window has passed is no loss.
        w.add(&1000, 10_000, 0, "");
        assert_eq!(w.lost.keys, 90);
    }

    #[test]
    fn f12_values_and_evidence_are_bounded_for_all_keys_together() {
        let lim = Limits {
            total: 50,
            evidence: 3,
            bytes: 100,
            ..max(1000, 1000)
        };
        let mut w = Distinct::new(1000, lim);
        for k in 0..100 {
            for v in 0..10 {
                w.add(&k, k, v, "0123456789");
                let (total, bytes) = w.held();
                assert!(total <= 50 && bytes <= 100, "{total} {bytes}");
            }
        }
        assert!(w.lost.keys > 0 && w.lost.evidence > 0);
        // A key alone may not have more either.
        let mut w = Distinct::new(1000, lim);
        assert_eq!((0..200).map(|v| w.add(&0, 1, v, "x")).last(), Some(50));
        assert_eq!(w.values(&0).iter().filter(|v| v.2.is_some()).count(), 3);
        assert_eq!(w.lost.values, 150);
        // Passed keys make room for the evidence of new ones.
        let mut w = Distinct::new(10, lim);
        for t in 0..100 {
            w.add(&t, t * 100, 0, "0123456789012345678901234567890123456789");
        }
        assert_eq!(w.lost, Lost::default());
    }

    #[test]
    fn f12_a_flood_of_new_keys_does_not_flush_one_that_is_being_counted() {
        for lim in [
            max(100, 1000),
            Limits {
                total: 100,
                ..max(10_000, 1000)
            },
        ] {
            let mut w = Distinct::new(1000, lim);
            let mut n = 0;
            for v in 0..40 {
                n = w.add(&-1, 1, v, "");
                // Two at once, so that it is not the newest key when more come.
                n = n.max(w.add(&-1, 1, v + 100, ""));
                for k in 0..500 {
                    w.add(&(v * 1000 + k), 2, 0, "");
                }
            }
            assert_eq!(n, 80);
            assert!(w.lost.keys > 0);
        }
    }
}
