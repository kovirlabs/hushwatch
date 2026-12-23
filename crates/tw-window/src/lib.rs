//! Sliding windows over event time.
//!
//! [`Distinct`] answers one question: how many different values did this
//! key have in the last so many seconds? Time is the events' own, so the
//! same input always gives the same answer. Memory is bounded; whatever a
//! bound throws away is counted in [`Lost`].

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
    /// Keys dropped because there were too many.
    pub keys: u64,
}

struct Seen<E> {
    ts: i64,
    evidence: E,
}

struct Slot<V, E> {
    newest: i64,
    seen: HashMap<V, Seen<E>>,
    by_time: BTreeSet<(i64, V)>,
}

/// Different values per key within a window, each with the evidence of the
/// last time it was seen.
pub struct Distinct<K, V, E> {
    window: i64,
    max_keys: usize,
    max_values: usize,
    slots: HashMap<K, Slot<V, E>>,
    /// Keys by the time of their newest event, for dropping the quietest.
    quiet: BTreeSet<(i64, K)>,
    pub lost: Lost,
}

impl<K, V, E> Distinct<K, V, E>
where
    K: Clone + Eq + Hash + Ord,
    V: Clone + Eq + Hash + Ord,
{
    /// `window` is in the unit of the timestamps.
    pub fn new(window: i64, max_keys: usize, max_values: usize) -> Self {
        Distinct {
            window,
            max_keys: max_keys.max(1),
            max_values: max_values.max(1),
            slots: HashMap::new(),
            quiet: BTreeSet::new(),
            lost: Lost::default(),
        }
    }

    /// Records a value and returns how many different ones the key has had
    /// in the window that ends at its newest event.
    pub fn add(&mut self, key: &K, ts: i64, value: V, evidence: E) -> usize {
        let newest = self.slots.get(key).map_or(ts, |s| s.newest.max(ts));
        if ts <= newest.saturating_sub(self.window) {
            self.lost.late += 1;
            return self.slots.get(key).map_or(0, |s| s.seen.len());
        }
        if !self.slots.contains_key(key)
            && self.slots.len() >= self.max_keys
            && let Some((_, k)) = self.quiet.pop_first()
        {
            // A key whose window has passed loses nothing by going.
            let old = self.slots.remove(&k).map_or(i64::MIN, |s| s.newest);
            if old > ts.saturating_sub(self.window) {
                self.lost.keys += 1;
            }
        }
        let s = self.slots.entry(key.clone()).or_insert_with(|| Slot {
            newest,
            seen: HashMap::new(),
            by_time: BTreeSet::new(),
        });
        self.quiet.remove(&(s.newest, key.clone()));
        s.newest = newest;
        self.quiet.insert((newest, key.clone()));

        match s.seen.get(&value) {
            Some(old) if old.ts > ts => {}
            old => {
                if let Some(old) = old {
                    s.by_time.remove(&(old.ts, value.clone()));
                }
                s.by_time.insert((ts, value.clone()));
                s.seen.insert(value, Seen { ts, evidence });
            }
        }
        while let Some((t, _)) = s.by_time.first() {
            let expired = *t <= newest.saturating_sub(self.window);
            if !expired && s.seen.len() <= self.max_values {
                break;
            }
            if let Some((_, v)) = s.by_time.pop_first() {
                s.seen.remove(&v);
                self.lost.values += u64::from(!expired);
            }
        }
        s.seen.len()
    }

    /// The values of a key now in the window, oldest first, with time and
    /// evidence.
    pub fn values(&self, key: &K) -> Vec<(&V, i64, &E)> {
        let Some(s) = self.slots.get(key) else {
            return vec![];
        };
        s.by_time
            .iter()
            .filter_map(|(t, v)| Some((v, *t, &s.seen.get(v)?.evidence)))
            .collect()
    }

    pub fn keys(&self) -> usize {
        self.slots.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_different_values_in_the_window() {
        let mut w = Distinct::new(10, 100, 100);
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
        let mut w = Distinct::new(10, 100, 100);
        w.add(&1, 100, "b", ());
        assert_eq!(w.add(&1, 95, "a", ()), 2);
        assert_eq!(w.add(&1, 90, "c", ()), 2);
        assert_eq!(w.lost.late, 1);
        // An older sighting does not make a value look older.
        w.add(&1, 92, "b", ());
        assert_eq!(w.values(&1).last().map(|v| v.1), Some(100));
    }

    #[test]
    fn memory_is_bounded_and_losses_are_counted() {
        let mut w = Distinct::new(1000, 10, 5);
        for v in 0..100 {
            w.add(&0, v, v, ());
        }
        assert_eq!((w.values(&0).len(), w.lost.values), (5, 95));
        for k in 1..100 {
            w.add(&k, 100 + k, 0, ());
        }
        assert_eq!((w.keys(), w.lost.keys), (10, 90));
        // Dropping a key whose window has passed is no loss.
        w.add(&1000, 10_000, 0, ());
        assert_eq!(w.lost.keys, 90);
    }
}
