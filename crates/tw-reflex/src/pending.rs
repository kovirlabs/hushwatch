//! Matches the guess made on a connection's first packet with its finished record.

use crate::Now;
use crate::config::{BadSetting, Drain};
use crate::evidence::{Basis, Evidence, usable};
use crate::track::Clock;
use std::collections::{HashMap, VecDeque};
use std::hash::Hash;

/// What the first packet can tell.
#[derive(Debug, Clone, Copy, Default)]
pub struct FirstPacket {
    pub new_to_host: bool,
    pub rare_on_network: bool,
    /// Different destinations this host tried within the last few seconds.
    pub fanout: u32,
}

/// What a first packet is worth.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Weights {
    /// The destination is new to the host and rare on the network.
    pub both: f64,
    /// Only one of the two.
    pub either: f64,
    /// Fan-out counts from here,
    pub fanout_from: u32,
    /// and is worth 1 at so many more.
    pub fanout_span: u32,
    /// Keep it below `watch_on`: one packet alone should not change a level.
    pub most: f64,
}

impl Default for Weights {
    fn default() -> Self {
        Weights {
            both: 1.5,
            either: 0.2,
            fanout_from: 20,
            fanout_span: 40,
            most: 2.0,
        }
    }
}

impl Weights {
    pub fn score(&self, p: FirstPacket) -> f64 {
        let novelty = match (p.new_to_host, p.rare_on_network) {
            (true, true) => self.both,
            (false, false) => 0.0,
            _ => self.either,
        };
        let above = f64::from(p.fanout.saturating_sub(self.fanout_from));
        let fanout = (above / f64::from(self.fanout_span.max(1))).min(1.0);
        (novelty + fanout).min(self.most)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum How {
    Stored,
    /// Same key and start: known already. Only what the guess is higher counts.
    Duplicate,
    /// Same key, another start: addresses and ports were used again.
    Replaced,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Opened {
    pub how: How,
    /// For [`crate::HostReflex::event`].
    pub evidence: Evidence,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Settled {
    /// The guess, if there was one.
    pub guess: Option<f64>,
    /// The final score less the guess. Above 0: it looked harmless and was not.
    pub surprise: f64,
    /// For [`crate::HostReflex::event`].
    pub evidence: Evidence,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    pub matched: u64,
    pub unmatched: u64,
    pub evicted: u64,
    pub expired: u64,
}

#[derive(Debug, Clone)]
struct Entry {
    seq: u64,
    start: i64,
    score: f64,
    opened: i64,
}

/// Open connections, a limited number; the oldest go first. A guess that is lost
/// costs nothing but some charge counted twice: the finished record then counts in
/// full. So flooding this table hides nothing.
#[derive(Debug, Clone)]
pub struct Pending<K> {
    map: HashMap<K, Entry>,
    order: VecDeque<(K, u64, i64)>,
    seq: u64,
    clock: Clock,
    drain: Drain,
    cap: usize,
    ttl: i64,
    tolerance: i64,
    max_final: f64,
    counters: Counters,
}

impl<K: Eq + Hash + Clone> Pending<K> {
    /// `tau` as in the settings of the hosts, in seconds. A guess is kept for `ttl`
    /// microseconds; two starts are the same within `tolerance` microseconds.
    pub fn new(
        now: Now,
        cap: usize,
        tau: f64,
        ttl: i64,
        tolerance: i64,
        max_final: f64,
    ) -> Result<Self, BadSetting> {
        if cap == 0 || ttl <= 0 || tolerance < 0 {
            return Err(BadSetting(
                "cap and ttl must be above 0, tolerance not below",
            ));
        }
        if !(max_final > 0.0 && max_final.is_finite()) {
            return Err(BadSetting("max_final must be above 0"));
        }
        Ok(Pending {
            map: HashMap::new(),
            order: VecDeque::new(),
            seq: 0,
            clock: Clock::new(now),
            drain: Drain::new(tau)?,
            cap,
            ttl,
            tolerance,
            max_final,
            counters: Counters::default(),
        })
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub fn counters(&self) -> Counters {
        self.counters
    }

    /// A first packet. `start` is the time in it, and only told apart from others.
    pub fn open(&mut self, now: Now, key: K, start: i64, score: f64) -> Opened {
        self.expire(now);
        let t = self.clock.go(now);
        let score = usable(score);
        let how = match self.map.get_mut(&key) {
            Some(e) if e.start.abs_diff(start) <= self.tolerance.unsigned_abs() => {
                // Otherwise a forged packet just before could take the guess's place.
                let more = (score - e.score).max(0.0);
                e.score += more;
                return Opened {
                    how: How::Duplicate,
                    evidence: Evidence::one_way(more),
                };
            }
            Some(_) => How::Replaced,
            None => How::Stored,
        };
        if how == How::Stored && self.map.len() >= self.cap {
            self.evict();
        }
        self.seq += 1;
        self.order.push_back((key.clone(), self.seq, t));
        let entry = Entry {
            seq: self.seq,
            start,
            score,
            opened: t,
        };
        self.map.insert(key, entry);
        self.compact();
        Opened {
            how,
            evidence: Evidence::one_way(score),
        }
    }

    /// The finished record. `basis` is [`Basis::Exchange`] only if the host that is
    /// charged had to receive answers: a connection that nobody answered, or that
    /// was refused, is finished too, and can still be forged.
    pub fn close(&mut self, now: Now, key: &K, start: i64, score: f64, basis: Basis) -> Settled {
        let t = self.clock.go(now);
        let score = usable(score).min(self.max_final);
        let tolerance = self.tolerance.unsigned_abs();
        let same = |e: &Entry| e.start.abs_diff(start) <= tolerance;
        let found = if self.map.get(key).is_some_and(same) {
            self.counters.matched += 1;
            self.map.remove(key)
        } else {
            self.counters.unmatched += 1;
            None
        };
        // Less what is *left* of the guess: a high guess long ago, perhaps from a
        // forged packet, must not make a long connection count less.
        let left = found.as_ref().map_or(0.0, |e| {
            e.score * self.drain.left(t.saturating_sub(e.opened))
        });
        let guess = found.map(|e| e.score);
        Settled {
            guess,
            surprise: score - guess.unwrap_or(0.0),
            evidence: Evidence {
                any: (score - left).max(0.0),
                proven: Evidence::new(score, basis).proven,
            },
        }
    }

    /// Drops guesses for which no record came within `ttl`.
    pub fn expire(&mut self, now: Now) {
        let t = self.clock.go(now);
        while let Some((_, _, opened)) = self.order.front() {
            if t.saturating_sub(*opened) <= self.ttl {
                break;
            }
            if self.pop() {
                self.counters.expired += 1;
            }
        }
    }

    fn evict(&mut self) {
        while !self.order.is_empty() {
            if self.pop() {
                self.counters.evicted += 1;
                return;
            }
        }
    }

    /// Takes the first out of the queue; true if it still stood for a guess.
    fn pop(&mut self) -> bool {
        let Some((key, seq, _)) = self.order.pop_front() else {
            return false;
        };
        let live = self.map.get(&key).is_some_and(|e| e.seq == seq);
        if live {
            self.map.remove(&key);
        }
        live
    }

    /// Closed connections leave their place in the queue behind.
    fn compact(&mut self) {
        if self.order.len() > self.cap.saturating_mul(2) {
            let map = &self.map;
            self.order
                .retain(|(k, seq, _)| map.get(k).is_some_and(|e| e.seq == *seq));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SECOND;

    #[test]
    fn a_flood_stays_within_bounds() {
        let mut p = Pending::new(Now(0), 1000, 300.0, 3600 * SECOND, 1000, 4.0).unwrap();
        for i in 0..1_000_000i64 {
            let now = Now(i * 100);
            let _ = p.open(now, i, now.0, 1.0);
            if i % 3 == 0 {
                p.close(now, &i, now.0, 0.0, Basis::OneWay);
            }
            assert!(p.len() <= 1000 && p.order.len() <= 2000);
        }
        assert!(p.counters().evicted > 0);
    }
}
