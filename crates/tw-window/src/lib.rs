//! Sliding windows over event time.
//!
//! [`Distinct`] answers one question: how many different values did this
//! key have in the last so many seconds? Time is the events' own, so the
//! same input always gives the same answer. The caller has to make sure that
//! no event is dated ahead of the others: it would make them late.
//!
//! Memory is bounded; whatever a bound throws away is counted in [`Lost`].
//! When there are too many keys, those whose window has passed go first. Then
//! the one goes that has been without an event the longest, by order of
//! arrival, which no sender can forge. Keys that are close to a threshold
//! have up to half of the room to themselves, so that a flood of others does
//! not push them out, and they do not keep new keys out either.
//!
//! No choice of what to drop is safe against everything: whoever brings more
//! keys than fit between two events of another key can push that one out.
//! [`Lost::keys`] grows when that happens, and callers must make it seen.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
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
    /// A key with this many values is close to a threshold.
    pub close: usize,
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
    /// Its place in the order of arrival, and the clock then.
    order: u64,
    touched: i64,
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
    /// Keys by the arrival of their last event: the ones close to a
    /// threshold, and all others.
    close: BTreeMap<u64, K>,
    far: BTreeMap<u64, K>,
    arrivals: u64,
    /// The latest time seen for any key.
    clock: i64,
    total: usize,
    bytes: usize,
    pub lost: Lost,
    /// Keys that were let go to make room, whether or not that lost anything.
    /// For the caller to empty.
    pub dropped: Vec<K>,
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
            close: BTreeMap::new(),
            far: BTreeMap::new(),
            arrivals: 0,
            clock: i64::MIN,
            total: 0,
            bytes: 0,
            lost: Lost::default(),
            dropped: Vec::new(),
        }
    }

    /// The time of the newest event of a key.
    pub fn newest(&self, key: &K) -> Option<i64> {
        self.slots.get(key).map(|s| s.newest)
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
        self.clock = self.clock.max(ts);
        if !self.slots.contains_key(key) && self.slots.len() >= self.max.keys {
            self.make_room(key);
        }
        let need = evidence.bytes();
        while self.bytes.saturating_add(need) > self.max.bytes && self.drop_passed(key) {}

        let mut s = self.take(key).unwrap_or_else(|| Slot {
            newest,
            order: 0,
            touched: 0,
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
        while self.total > self.max.total && self.make_room(key) {}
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
        self.close.remove(&s.order);
        self.far.remove(&s.order);
        self.total -= s.seen.len();
        self.bytes -= s.bytes;
        Some(s)
    }

    /// Puts a key back as the last to have arrived.
    fn put(&mut self, key: &K, mut s: Slot<V, E>) {
        self.arrivals += 1;
        (s.order, s.touched) = (self.arrivals, self.clock);
        if s.seen.len() >= self.max.close {
            self.close.insert(s.order, key.clone());
        } else {
            self.far.insert(s.order, key.clone());
        }
        self.total += s.seen.len();
        self.bytes += s.bytes;
        self.slots.insert(key.clone(), s);
        if self.close.len() > (self.max.keys / 2).max(1)
            && let Some((_, k)) = self.close.pop_first()
        {
            // It joins the others as the last of them to go.
            self.arrivals += 1;
            if let Some(s) = self.slots.get_mut(&k) {
                s.order = self.arrivals;
            }
            self.far.insert(self.arrivals, k);
        }
    }

    /// The key without an event for the longest, of one kind.
    fn oldest(of: &BTreeMap<u64, K>, except: &K) -> Option<K> {
        of.values().find(|k| *k != except).cloned()
    }

    /// Drops a key that has had no event for a whole window. That loses
    /// nothing. By the common clock, and not by the times of its own events:
    /// those of a source whose clock is slow always look old.
    fn drop_passed(&mut self, except: &K) -> bool {
        let start = self.clock.saturating_sub(self.window);
        let passed = [&self.far, &self.close]
            .into_iter()
            .filter_map(|of| Self::oldest(of, except))
            .find(|k| self.slots.get(k).is_some_and(|s| s.touched <= start));
        passed.is_some_and(|k| self.let_go(k))
    }

    fn make_room(&mut self, except: &K) -> bool {
        if self.drop_passed(except) {
            return true;
        }
        let least = Self::oldest(&self.far, except).or_else(|| Self::oldest(&self.close, except));
        let Some(k) = least else {
            return false;
        };
        self.lost.keys += 1;
        self.let_go(k)
    }

    fn let_go(&mut self, k: K) -> bool {
        let had = self.take(&k).is_some();
        self.dropped.push(k);
        had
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
            close: 4,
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
    fn f12_a_flood_of_new_keys_does_not_flush_one_that_is_close() {
        for lim in [
            max(100, 1000),
            Limits {
                total: 200,
                ..max(10_000, 1000)
            },
        ] {
            let mut w = Distinct::new(1000, lim);
            let mut n = 0;
            for v in 0..40 {
                n = w.add(&-1, 1, v, "");
                // The first few come in peace.
                for k in 0..if v < 3 { 0 } else { 500 } {
                    w.add(&(v * 1000 + k), 2, 0, "");
                }
            }
            assert_eq!(n, 40);
            assert!(w.lost.keys > 0);
        }
    }

    #[test]
    fn f15_keys_that_are_close_do_not_fill_the_table() {
        let mut w = Distinct::new(1000, max(100, 1000));
        for k in 0..1000 {
            for v in 0..5 {
                w.add(&k, 1, v, "");
            }
        }
        // Between two events of a new key come fewer than half the table.
        let mut n = 0;
        for v in 0..10 {
            n = w.add(&-1, 1, v, "");
            for k in 0..8 {
                for x in 0..5 {
                    w.add(&(2000 + v * 100 + k), 1, x, "");
                }
            }
        }
        assert_eq!(n, 10);
    }

    #[test]
    fn f15_a_source_with_a_slow_clock_is_not_dropped_as_passed() {
        let mut w = Distinct::new(10, max(3, 10));
        for v in 0..4 {
            w.add(&"slow", v, v, "");
            w.add(&"a", 5000 + v, 0, "");
            w.add(&"b", 5000 + v, 0, "");
            w.add(&"c", 5000 + v, 0, "");
        }
        // It is dropped, for want of room, and that is counted.
        assert!(w.lost.keys > 0);
    }

    #[test]
    fn f15_decoys_do_not_keep_new_keys_out() {
        let mut w = Distinct::new(1000, max(100, 1000));
        // The table is full of keys with two values, and more of them come.
        let mut decoy = 0;
        let mut decoys = |w: &mut Distinct<i32, i32, &str>, n| {
            for _ in 0..n {
                decoy += 1;
                w.add(&decoy, 1, 0, "");
                w.add(&decoy, 1, 1, "");
            }
        };
        decoys(&mut w, 200);
        let mut n = 0;
        for v in 0..40 {
            n = w.add(&-1, 1, v, "");
            decoys(&mut w, 20);
        }
        assert_eq!(n, 40);
    }
}
