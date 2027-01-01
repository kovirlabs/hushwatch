//! One day: what is kept of it, and who has a place in it.

use crate::follow::{Follow, note_vlan};
use crate::key::{DAY_SLOTS, Feature, Key, Kind, SLOT_MINUTES, SLOT_WORDS};
use crate::quiet::{Extra, Hint};
use crate::{DAY, HOUR, MINUTE, Settings, facts::Fact};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::Arc;

/// Minutes of a day, as bits.
const WORDS: usize = 1440 / 64 + 1;

/// How days are written now. Older ones have fewer numbers in a row, and get room
/// for the new ones when they are read. What was not counted then stays unknown,
/// so they keep a number of their own: 0 and 1 become 3, for which it is not known
/// in which slots something was seen, and 2 becomes 4, for which it is. Of neither
/// is it known what was uploaded.
const FORMAT: u8 = 5;
const NO_SLOTS: u8 = 3;
const NO_UPLOADS: u8 = 4;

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
    /// The slots in which something was seen: for each of [`Kind::marks`] a set
    /// of [`SLOT_WORDS`] words, or nothing at all.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) slots: Vec<u64>,
    /// The same for [`Kind::signs`], if [`Day::extra`] is kept.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) signs: Vec<u64>,
    /// Of an agent: the address its machine had last, and when, in milliseconds
    /// since midnight.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) addr: Option<(u32, IpAddr)>,
}

impl Record {
    fn score(&self) -> Score {
        (self.before, self.strong)
    }

    pub(crate) fn hours(&self, k: Kind) -> impl Iterator<Item = (i64, &[u64])> {
        let rows = self.hours.chunks_exact(1 + k.features().len());
        rows.map(|r| (r[0] as i64, &r[1..]))
    }

    /// Whether something was seen in a slot of the day.
    pub(crate) fn seen_in(&self, mark: usize, slot: usize) -> bool {
        let w = self.slots.get(mark * SLOT_WORDS + slot / 64);
        w.is_some_and(|w| w >> (slot % 64) & 1 == 1)
    }

    /// The same for a [`crate::key::sign`].
    pub(crate) fn signed(&self, sign: usize, slot: usize) -> bool {
        let w = self.signs.get(sign * SLOT_WORDS + slot / 64);
        w.is_some_and(|w| w >> (slot % 64) & 1 == 1)
    }

    fn sign(&mut self, f: &Fact, at: i64) {
        let slot = slot_at(at);
        for m in f.signs {
            self.signs.resize(f.key.kind().signs() * SLOT_WORDS, 0);
            if let Some(w) = self.signs.get_mut(m * SLOT_WORDS + slot / 64) {
                *w |= 1 << (slot % 64);
            }
        }
    }

    /// Adds what happened `at` microseconds after midnight.
    fn add(&mut self, f: &Fact, at: i64, minutes: Option<&[Feature]>, times: usize) {
        self.strong |= f.strong;
        note_vlan(self, f.vlan);
        let kind = f.key.kind();
        for m in f.marks {
            self.slots.resize(kind.marks() * SLOT_WORDS, 0);
            let slot = slot_at(at);
            if let Some(w) = self.slots.get_mut(m * SLOT_WORDS + slot / 64) {
                *w |= 1 << (slot % 64);
            }
        }
        if let Some(a) = f.addr {
            self.addr = self.addr.max(Some(((at / 1000) as u32, a)));
        }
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
            if *n > 0
                && minutes.is_some_and(|m| m.contains(feature) || *feature == Feature::Packets)
            {
                let slot = (i as i64 * 1440 + at / MINUTE) as u16;
                let n = u32::try_from(*n).unwrap_or(u32::MAX);
                match self.minutes.binary_search_by_key(&slot, |m| m.0) {
                    Ok(p) => self.minutes[p].1 = self.minutes[p].1.saturating_add(n),
                    Err(p) => self.minutes.insert(p, (slot, n)),
                }
            }
        }
        if kind.is_pair() && !f.at_end {
            let ms = (at / 1000) as u32;
            let p = self.times.partition_point(|t| *t <= ms);
            self.times.insert(p, ms);
            if self.times.len() > times {
                self.times.remove(0);
            }
        }
    }
}

/// The slot of a time after midnight.
fn slot_at(at: i64) -> usize {
    (at / (SLOT_MINUTES * MINUTE)) as usize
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

/// Shared with copies that are being read ([`Day::copy`]). Whoever changes a record that
/// a copy still has gets one of its own, so nothing changes under a reader.
type Records = HashMap<Key, Arc<Record>>;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct Day {
    /// See [`FORMAT`].
    #[serde(default)]
    format: u8,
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
    /// For the rules in [`crate::quiet`] alone. If there is none, it was not noted on this
    /// day, or not on all of it, and is not known. Versions that do not have it read
    /// the rest of the file, and leave this out when they write it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) extra: Option<Extra>,
    #[serde(with = "as_list")]
    pub(crate) records: Records,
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
    use super::{Arc, Key, Record, Records};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(m: &Records, s: S) -> Result<S::Ok, S::Error> {
        let mut all: Vec<(&Key, &Record)> = m.iter().map(|(k, r)| (k, &**r)).collect();
        all.sort_unstable_by_key(|x| x.0);
        s.collect_seq(all)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Records, D::Error> {
        let all = Vec::<(Key, Record)>::deserialize(d)?.into_iter();
        Ok(all.map(|(k, r)| (k, Arc::new(r))).collect())
    }
}

impl Day {
    pub(crate) fn new(day: i64, follow: Follow) -> Day {
        Day {
            format: FORMAT,
            day,
            follow,
            last: i64::MIN,
            ..Day::default()
        }
    }

    /// What there is of devices and accounts, to be read while this one goes on. It costs
    /// little: the records themselves are not copied.
    pub(crate) fn copy(&self) -> Day {
        let mine = |k: &Key| matches!(k.kind(), Kind::Host | Kind::Account);
        let records = self.records.iter().filter(|(k, _)| mine(k));
        Day {
            format: self.format,
            day: self.day,
            last: self.last,
            heard: self.heard.clone(),
            lost: self.lost.clone(),
            records: records.map(|(k, r)| (k.clone(), r.clone())).collect(),
            ..Day::default()
        }
    }

    /// Whether what was read from a file makes sense, so that nothing later
    /// stumbles over it.
    pub(crate) fn sound(&mut self) -> bool {
        self.recount();
        if self.format < NO_SLOTS {
            let hosts = if self.format == 0 { 7 } else { 8 };
            self.widen(Kind::Host, hosts);
            self.widen(Kind::Pair, 2);
            self.format = if self.format < 2 {
                NO_SLOTS
            } else {
                NO_UPLOADS
            };
        }
        let sets = |all: &[u64], n: usize| {
            let rest = DAY_SLOTS as usize % 64;
            all.is_empty()
                || all.len() == n * SLOT_WORDS
                    && (all.chunks(SLOT_WORDS)).all(|s| s[SLOT_WORDS - 1] >> rest == 0)
        };
        let slots = |k: &Key, r: &Record| {
            sets(&r.slots, k.kind().marks()) && sets(&r.signs, k.kind().signs())
        };
        let hours = |k: &Key, r: &Record| {
            let width = 1 + k.kind().features().len();
            let h: Vec<u64> = r.hours.iter().step_by(width).copied().collect();
            r.hours.len().is_multiple_of(width)
                && h.is_sorted_by(|a, b| a < b)
                && h.iter().all(|h| *h < 24)
        };
        let begin = self.day.checked_mul(DAY);
        begin.is_some_and(|b| self.last == i64::MIN || (b..b + DAY).contains(&self.last))
            && self.format <= FORMAT
            && self.extra.as_ref().is_none_or(Extra::sound)
            && self.heard.values().all(|w| w.len() == WORDS)
            && self.records.iter().all(|(k, r)| {
                hours(k, r)
                    && slots(k, r)
                    && r.vlans.is_sorted_by(|a, b| a < b)
                    && r.minutes.is_sorted_by(|a, b| a.0 < b.0)
                    && r.times.is_sorted()
                    && r.times.iter().all(|t| i64::from(*t) < DAY / 1000)
            })
    }

    /// Whether it was noted in which slots something was seen.
    pub(crate) fn has_slots(&self) -> bool {
        self.format >= NO_UPLOADS
    }

    /// Whether uploads were counted.
    pub(crate) fn has_uploads(&self) -> bool {
        self.format == FORMAT
    }

    /// Rows with `old` numbers get as many as there are now. If they do not fit,
    /// they are left as they are, and found out.
    fn widen(&mut self, kind: Kind, old: usize) {
        let more = vec![0; kind.features().len() - old];
        for (k, r) in &mut self.records {
            if k.kind() == kind && r.hours.len().is_multiple_of(old + 1) {
                let rows = r.hours.chunks_exact(old + 1);
                Arc::make_mut(r).hours = rows.flat_map(|h| [h, &more].concat()).collect();
            }
        }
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
            // The end of a connection is not another event.
            l.events += u64::from(!f.at_end);
            return;
        }
        let Some(r) = self.records.get_mut(&f.key) else {
            return;
        };
        let minutes = (by_minute && !kind.is_pair()).then_some(&set.minutes[..]);
        let r = Arc::make_mut(r);
        r.add(f, at, minutes, set.times);
        if self.extra.is_some() {
            r.sign(f, at);
        }
    }

    /// Takes in what is about no series. Only of devices that have a place.
    pub(crate) fn hint(&mut self, h: &Hint, at: i64, set: &Settings) {
        let there = match h {
            Hint::Reached(a, _) => self.records.contains_key(&Key::Host(*a)),
            _ => true,
        };
        if let Some(e) = self.extra.as_mut().filter(|_| there) {
            e.take(h, slot_at(at), &set.quiet);
        }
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
            if let (Key::Host(a), Some(e)) = (&k, &mut self.extra) {
                e.gone(*a);
            }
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
        self.records.insert(f.key.clone(), Arc::new(r));
        true
    }

    /// Lets go of what is too old for its kind, on the day `today`. Returns
    /// whether there was anything.
    pub(crate) fn fold(&mut self, today: i64, set: &Settings) -> bool {
        let age = today - self.day;
        let mut changed = false;
        if age > i64::from(set.minute_days) {
            for r in self.records.values_mut().filter(|r| !r.minutes.is_empty()) {
                Arc::make_mut(r).minutes = Vec::new();
                changed = true;
            }
        }
        if age > i64::from(set.quiet.days) {
            changed |= self.extra.as_mut().is_some_and(Extra::fold);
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
