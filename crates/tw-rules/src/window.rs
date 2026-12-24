//! A window that also judges what comes late.
//!
//! A connection is reported when it ends, so one that is held open is told
//! long after others that began at the same time. Such an event is counted
//! among those of its own time, which are kept in slices for as long as there
//! is room. The room is limited, and separate from that of the live window.
//! If a slice that would be needed is gone, the event is counted as late, and
//! many of those for one key are a finding of their own.

use crate::Raw;
use std::collections::BTreeSet;
use std::hash::Hash;
use tw_window::{Distinct, Limits};

/// Slices of a window. A burst that is shorter than all but one of them is
/// always inside a window made of whole ones, and none is ever longer.
const SLICES: i64 = 4;
/// Windows during which late events add up.
const LATE_WINDOWS: i64 = 10;

pub struct Window<K, V> {
    threshold: usize,
    window: i64,
    slice: i64,
    pub live: Distinct<K, V, Raw>,
    past: Distinct<(K, i64), V, Raw>,
    unjudged: Distinct<K, V, Raw>,
    /// The latest slice that was given up for lack of room.
    forgotten: i64,
    clock: i64,
    /// Events that could not be judged.
    pub late: u64,
}

/// A threshold that was reached.
pub struct Hit<V> {
    pub n: usize,
    pub values: Vec<V>,
    pub evidence: Vec<Raw>,
    /// Whether these are only events that came too late to say more.
    pub late: bool,
}

impl<K, V> Window<K, V>
where
    K: Clone + Eq + Hash + Ord,
    V: Clone + Eq + Hash + Ord,
{
    pub fn new(threshold: usize, window: i64, max: Limits) -> Self {
        let slice = (window / SLICES).max(1);
        let part = |n: usize| Limits {
            total: (max.total / n).max(threshold),
            bytes: max.bytes / n,
            ..max
        };
        Window {
            threshold,
            window,
            slice,
            live: Distinct::new(window, max),
            past: Distinct::new(slice, part(2)),
            unjudged: Distinct::new(window.saturating_mul(LATE_WINDOWS), part(8)),
            forgotten: i64::MIN,
            clock: i64::MIN,
            late: 0,
        }
    }

    pub fn threshold(&self) -> usize {
        self.threshold
    }

    /// Counts a value at the time `ts`. `clock` is the latest time known.
    pub fn add(&mut self, key: &K, ts: i64, clock: i64, value: V, raw: Raw) -> Option<Hit<V>> {
        self.clock = self.clock.max(clock);
        let newest = self.live.newest(key);
        let in_order = newest.map_or(ts > self.clock.saturating_sub(self.window), |n| ts >= n);
        let n = self.live.add(key, ts, value.clone(), raw.clone());
        self.live.dropped.clear();
        let at = ts.div_euclid(self.slice);
        self.past
            .add(&(key.clone(), at), ts, value.clone(), raw.clone());
        for (_, slice) in self.past.dropped.drain(..) {
            self.forgotten = self.forgotten.max(slice);
        }
        if n >= self.threshold {
            return Some(hit(self.live.values(key), false));
        }
        if in_order {
            return None;
        }
        let best = (at - SLICES + 1..=at)
            .map(|first| (first..first + SLICES).map(|s| (key.clone(), s)))
            .map(|keys| {
                let all = keys.flat_map(|k| self.past.values(&k)).collect();
                hit(all, false)
            })
            .max_by_key(|h| h.n)
            .filter(|h| h.n >= self.threshold);
        if best.is_some() || at - SLICES >= self.forgotten {
            return best;
        }
        self.late += 1;
        let n = self.unjudged.add(key, self.clock, value, raw);
        self.unjudged.dropped.clear();
        (n >= self.threshold).then(|| hit(self.unjudged.values(key), true))
    }
}

fn hit<V: Clone + Ord>(all: Vec<(&V, i64, Option<&Raw>)>, late: bool) -> Hit<V> {
    let mut known = BTreeSet::new();
    let mut h = Hit {
        n: 0,
        values: vec![],
        evidence: vec![],
        late,
    };
    for (v, _, raw) in all {
        if known.insert(v) {
            h.n += 1;
            h.values.push(v.clone());
            h.evidence.extend(raw.cloned());
        }
    }
    h
}
