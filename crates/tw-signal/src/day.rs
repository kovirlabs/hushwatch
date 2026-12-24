//! One day: what is kept of it, and who has a place in it.

use crate::follow::{Follow, note_vlan};
use crate::key::{Feature, Key, Kind};
use crate::{DAY, HOUR, MINUTE, Settings, facts::Fact};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

/// Minutes of a day, as bits.
const WORDS: usize = 1440 / 64 + 1;

/// How well known somebody is on a day: on how many days before it was there,
/// and whether something shows that it exists. Whoever has less makes way.
pub(crate) type Score = (u16, bool);

/// What is kept of one entity on one day.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct Record {
    /// Days on which it was there before, when it got its place.
    pub(crate) before: u16,
    pub(crate) strong: bool,
    /// It may have been turned away earlier on the same day.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) partly: bool,
    /// The VLANs it was seen in, to find guests that are named later.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) vlans: Vec<u16>,
    /// For each hour with something: the hour, then a number for each of
    /// [`Kind::features`]. In order of hours.
    pub(crate) hours: Vec<u64>,
    /// Counts by minute: position of the feature * 1440 + the minute. In order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) minutes: Vec<(u16, u32)>,
    /// The latest times, in milliseconds since midnight. In order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) times: Vec<u32>,
}

impl Record {
    fn score(&self) -> Score {
        (self.before, self.strong)
    }

    pub(crate) fn hours(&self, k: Kind) -> impl Iterator<Item = (i64, &[u64])> {
        let rows = self.hours.chunks_exact(1 + k.features().len());
        rows.map(|r| (r[0] as i64, &r[1..]))
    }

    /// Adds what happened `at` microseconds after midnight.
    fn add(&mut self, f: &Fact, at: i64, minutes: Option<&[Feature]>, times: usize) {
        self.strong |= f.strong;
        note_vlan(self, f.vlan);
        let kind = f.key.kind();
        let all = kind.features();
        let (hour, width) = ((at / HOUR) as u64, 1 + all.len());
        // Most events belong to the last hour there is.
        let rows = self.hours.len() / width;
        let from = (0..rows).rev().find(|r| self.hours[r * width] <= hour);
        let row = match from {
            Some(r) if self.hours[r * width] == hour => r,
            r => {
                let new = r.map_or(0, |r| r + 1);
                let empty = std::iter::once(hour).chain(all.iter().map(|_| 0));
                self.hours.splice(new * width..new * width, empty);
                new
            }
        };
        for (feature, n) in &f.adds {
            let Some(i) = all.iter().position(|x| x == feature) else {
                continue;
            };
            let v = &mut self.hours[row * width + 1 + i];
            if *feature == Feature::Destinations {
                *v |= n;
                continue;
            }
            *v = v.saturating_add(*n);
            if *n > 0 && minutes.is_some_and(|m| m.contains(feature)) {
                let slot = (i as i64 * 1440 + at / MINUTE) as u16;
                let n = u32::try_from(*n).unwrap_or(u32::MAX);
                match self.minutes.binary_search_by_key(&slot, |m| m.0) {
                    Ok(p) => self.minutes[p].1 = self.minutes[p].1.saturating_add(n),
                    Err(p) => self.minutes.insert(p, (slot, n)),
                }
            }
        }
        if kind.is_pair() {
            let ms = (at / 1000) as u32;
            let p = self.times.partition_point(|t| *t <= ms);
            self.times.insert(p, ms);
            if self.times.len() > times {
                self.times.remove(0);
            }
        }
    }
}

impl Lost {
    /// The best score there can be: anybody may be missing.
    pub(crate) const ANYBODY: Score = (u16::MAX, true);
}

/// What the lack of places cost one kind on one day.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct Lost {
    /// Events that were not counted.
    pub(crate) events: u64,
    /// Entities that had a place and made way.
    pub(crate) made_way: u64,
    /// The best score among all that were turned away or made way. Whoever has
    /// more was not among them.
    pub(crate) best: Score,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct Day {
    /// Days since 1970.
    pub(crate) day: i64,
    /// The latest time in it at which an event began or ended.
    pub(crate) last: i64,
    /// The last line of each input that was counted here.
    pub(crate) lines: BTreeMap<String, u64>,
    /// The minutes in which each source was heard, as bits.
    pub(crate) heard: BTreeMap<String, Vec<u64>>,
    pub(crate) lost: BTreeMap<Kind, Lost>,
    /// Who was left out when this was written.
    #[serde(default)]
    pub(crate) follow: Follow,
    #[serde(with = "as_list")]
    pub(crate) records: HashMap<Key, Record>,
    /// Places taken of each kind.
    #[serde(skip)]
    taken: HashMap<Kind, usize>,
    /// Nobody of this kind has less than this. It saves going through all for
    /// each one of a flood.
    #[serde(skip)]
    least: HashMap<Kind, Score>,
}

/// JSON has only text for names, so the records are a list, in a fixed order.
mod as_list {
    use super::{Key, Record};
    use serde::{Deserialize, Deserializer, Serializer};
    use std::collections::HashMap;

    pub fn serialize<S: Serializer>(m: &HashMap<Key, Record>, s: S) -> Result<S::Ok, S::Error> {
        let mut all: Vec<_> = m.iter().collect();
        all.sort_unstable_by_key(|x| x.0);
        s.collect_seq(all)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<HashMap<Key, Record>, D::Error> {
        Ok(Vec::deserialize(d)?.into_iter().collect())
    }
}

impl Day {
    pub(crate) fn new(day: i64, follow: Follow) -> Day {
        Day {
            day,
            follow,
            last: i64::MIN,
            ..Day::default()
        }
    }

    /// Whether what was read from a file makes sense, so that nothing later
    /// stumbles over it.
    pub(crate) fn sound(&mut self) -> bool {
        self.recount();
        let hours = |k: &Key, r: &Record| {
            let width = 1 + k.kind().features().len();
            let h: Vec<u64> = r.hours.iter().step_by(width).copied().collect();
            r.hours.len().is_multiple_of(width)
                && h.is_sorted_by(|a, b| a < b)
                && h.iter().all(|h| *h < 24)
        };
        let begin = self.day.checked_mul(DAY);
        begin.is_some_and(|b| self.last == i64::MIN || (b..b + DAY).contains(&self.last))
            && self.heard.values().all(|w| w.len() == WORDS)
            && self.records.iter().all(|(k, r)| {
                hours(k, r)
                    && r.vlans.is_sorted_by(|a, b| a < b)
                    && r.minutes.is_sorted_by(|a, b| a.0 < b.0)
                    && r.times.is_sorted()
                    && r.times.iter().all(|t| i64::from(*t) < DAY / 1000)
            })
    }

    pub(crate) fn recount(&mut self) {
        self.least.clear();
        self.taken.clear();
        for k in self.records.keys() {
            *self.taken.entry(k.kind()).or_default() += 1;
        }
    }

    /// Takes note that a source was at work. Returns whether that is new.
    pub(crate) fn mark(&mut self, source: &str, at: i64) -> bool {
        let minute = (at / MINUTE) as usize;
        if !self.heard.contains_key(source) {
            self.heard.insert(source.into(), vec![0; WORDS]);
        }
        let Some(w) = self.heard.get_mut(source) else {
            return false;
        };
        let (word, bit) = (&mut w[minute / 64], 1u64 << (minute % 64));
        let new = *word & bit == 0;
        *word |= bit;
        new
    }

    /// Whether this line was counted. If not, it is from now on.
    pub(crate) fn seen(&mut self, input: &str, line: u64) -> bool {
        match self.lines.get_mut(input) {
            Some(l) if line <= *l => return true,
            Some(l) => *l = line,
            None => {
                self.lines.insert(input.into(), line);
            }
        }
        false
    }

    /// Adds a fact, if there is a place for it. `before` tells on how many
    /// earlier days somebody was there.
    pub(crate) fn add(&mut self, f: &Fact, at: i64, set: &Settings, by_minute: bool, before: u16) {
        let kind = f.key.kind();
        if !self.records.contains_key(&f.key) && !self.admit(f, set, before) {
            let l = self.lost.entry(kind).or_default();
            l.events += 1;
            return;
        }
        let Some(r) = self.records.get_mut(&f.key) else {
            return;
        };
        let minutes = (by_minute && !kind.is_pair()).then_some(&set.minutes[..]);
        r.add(f, at, minutes, set.times);
    }

    /// Gives a new one a place, if need be that of one that is known less well.
    /// One owner of pairs gets at most a quarter: beyond that, only another pair
    /// of its own can make way.
    fn admit(&mut self, f: &Fact, set: &Settings, before: u16) -> bool {
        let kind = f.key.kind();
        let (places, score) = (set.places(kind), (before, f.strong));
        let taken = self.taken.get(&kind).copied().unwrap_or(0);
        let full = taken >= places;
        let lost = self.lost.get(&kind).copied();
        if full && self.least.get(&kind).is_some_and(|l| score <= *l) {
            let l = self.lost.entry(kind).or_default();
            l.best = l.best.max(score);
            return false;
        }
        // Counting is only worth it when it can matter.
        let share_full = kind.is_pair() && taken >= places / 4 && {
            let own = self.records.keys().filter(|k| k.same_owner(&f.key));
            own.count() >= places / 4
        };
        if full || share_full {
            let out = self
                .records
                .iter()
                .filter(|(k, r)| {
                    k.kind() == kind && r.score() < score && (!share_full || k.same_owner(&f.key))
                })
                .map(|(k, r)| (r.score(), k))
                .min()
                .map(|(s, k)| (s, k.clone()));
            let l = self.lost.entry(kind).or_default();
            l.best = l.best.max(out.as_ref().map_or(score, |o| o.0));
            let Some((_, k)) = out else {
                if !share_full {
                    self.least.insert(kind, score);
                }
                return false;
            };
            l.made_way += 1;
            self.records.remove(&k);
        } else {
            self.taken.insert(kind, taken + 1);
        }
        // It can have been turned away before only if it was not known to be
        // strong yet: places only ever go to better ones.
        let partly = lost.is_some_and(|l| l.best >= (before, false));
        let r = Record {
            before,
            strong: f.strong,
            partly,
            ..Record::default()
        };
        self.records.insert(f.key.clone(), r);
        true
    }

    /// Lets go of what is too old for its kind, on the day `today`. Returns
    /// whether there was anything.
    pub(crate) fn fold(&mut self, today: i64, set: &Settings) -> bool {
        let age = today - self.day;
        let mut changed = false;
        if age > i64::from(set.minute_days) {
            for r in self.records.values_mut().filter(|r| !r.minutes.is_empty()) {
                r.minutes = Vec::new();
                changed = true;
            }
        }
        if age >= i64::from(set.pair_days) {
            let n = self.records.len();
            self.records.retain(|k, _| k.kind() != Kind::Pair);
            changed |= self.lost.remove(&Kind::Pair).is_some() || self.records.len() < n;
            self.records.shrink_to_fit();
            self.recount();
        }
        changed
    }
}
