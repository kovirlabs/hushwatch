//! The days together: what goes into which, and the series read across them.

use crate::day::{Day, Record};
use crate::facts::{Fact, facts};
use crate::follow::Follow;
use crate::key::{Feature, Key, Kind, different, mark};
use crate::quiet::{Extra, Hint, hints};
use crate::{DAY, HOUR, MINUTE, SECOND, Settings, Site, Witness};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;
use tw_event::{Event, Source};

/// An event dated further ahead of the clock than this is in no series: where it
/// belongs is not known. No event can move this limit.
const AHEAD: i64 = 300 * SECOND;

/// A day, and since when its file is behind.
pub(crate) struct Slot {
    pub(crate) day: Day,
    pub(crate) unsaved: Option<Instant>,
    /// The same for what is being written now.
    pub(crate) writing: Option<Instant>,
}

impl Slot {
    pub(crate) fn new(day: Day) -> Slot {
        Slot {
            day,
            unsaved: None,
            writing: None,
        }
    }

    pub(crate) fn unsaved_since(&self, t: Instant) -> bool {
        let both = [self.unsaved, self.writing];
        both.iter().flatten().any(|u| *u <= t)
    }
}

/// Values one after the other, from `start` on, each for `step` microseconds.
/// `None` is not known, which is something else than 0.
#[derive(Clone, Debug, PartialEq)]
pub struct Series {
    /// Microseconds since 1970, UTC.
    pub start: i64,
    pub step: i64,
    pub values: Vec<Option<u64>>,
}

impl Series {
    /// The time at which a value begins, with the value.
    pub fn iter(&self) -> impl Iterator<Item = (i64, Option<u64>)> {
        let at = |i: usize| self.start + i as i64 * self.step;
        self.values
            .iter()
            .enumerate()
            .map(move |(i, v)| (at(i), *v))
    }

    /// The part from `from` up to `to`, which is not included. With this a
    /// baseline of some time ago can be made and compared with that of today.
    pub fn between(&self, from: i64, to: i64) -> Series {
        let n = |t: i64| {
            let n = (t - self.start).div_euclid(self.step);
            n.clamp(0, self.values.len() as i64) as usize
        };
        let (a, b) = (n(from + self.step - 1), n(to));
        Series {
            start: self.start + a as i64 * self.step,
            step: self.step,
            values: self.values.get(a..b).unwrap_or(&[]).to_vec(),
        }
    }
}

/// When the sources of some kind of events were at work. In minutes since 1970.
pub(crate) struct Cover(Vec<Work>);

struct Work {
    first: i64,
    last: i64,
    /// Stretches without a sign of life that are too long: first and last
    /// minute.
    gone: Vec<(i64, i64)>,
}

impl Cover {
    /// Whether everything from minute `a` to minute `b` would have been seen.
    pub(crate) fn known(&self, a: i64, b: i64) -> bool {
        // One that began later, such as a second sensor, was not missed before.
        let mut begun = self.0.iter().filter(|w| w.first <= b).peekable();
        begun.peek().is_some()
            && begun.all(|w| {
                let next = w.gone.partition_point(|g| g.1 < a);
                w.first <= a && b <= w.last && w.gone.get(next).is_none_or(|g| g.0 > b)
            })
    }
}

/// All series. [`crate::Book`] keeps them on disk.
pub struct Store {
    pub(crate) set: Settings,
    site: Site,
    pub(crate) follow: Follow,
    pub(crate) days: BTreeMap<i64, Slot>,
    /// The latest time in any event that was believed. It can be ahead of the
    /// clock: see [`Store::end`] and [`Store::today`].
    latest: i64,
    /// This machine's clock when it was last told, or `i64::MIN`.
    wall: i64,
    /// The latest time in the files, and when these were read.
    loaded: Option<(i64, Instant)>,
    /// The day for which old ones were last let go.
    folded: Option<i64>,
    /// Days whose files are to be removed.
    pub(crate) remove: Vec<i64>,
    /// Save everything that is unsaved since this moment.
    pub(crate) hurry: Option<Instant>,
    seen_before: u64,
    ahead: u64,
    too_old: u64,
    no_time: u64,
    pub(crate) unreadable_files: u64,
    pub(crate) save_errors: u64,
    /// In a copy, in which nothing changes any more: worked out once for each kind.
    covers: BTreeMap<Kind, Arc<Cover>>,
}

fn day_of(t: i64) -> i64 {
    t.div_euclid(DAY)
}

impl Store {
    pub fn new(set: Settings, site: Site) -> Store {
        Store {
            follow: Follow::new(&set, &site),
            set,
            site,
            days: BTreeMap::new(),
            latest: i64::MIN,
            wall: i64::MIN,
            loaded: None,
            folded: None,
            remove: vec![],
            hurry: None,
            seen_before: 0,
            ahead: 0,
            too_old: 0,
            no_time: 0,
            unreadable_files: 0,
            save_errors: 0,
            covers: BTreeMap::new(),
        }
    }

    /// The same without any days, for a copy: its series end where these do now.
    pub(crate) fn frame(&self) -> Store {
        Store {
            latest: self.latest,
            wall: self.wall,
            ..Store::new(self.set.clone(), self.site.clone())
        }
    }

    /// Fills a copy with days. After that it is only read.
    pub(crate) fn fill(mut self, days: impl Iterator<Item = Day>) -> Store {
        self.days = days.map(|d| (d.day, Slot::new(d))).collect();
        let any = [
            Key::Host(IpAddr::from([0, 0, 0, 0])),
            Key::Account(String::new()),
        ];
        self.covers = (any.iter().map(|k| (k.kind(), Arc::new(self.cover(k))))).collect();
        self
    }

    /// What was read from the files. Nothing is too old before the clock is told.
    pub(crate) fn load(&mut self, days: Vec<Day>, now: Instant) {
        for mut d in days {
            self.latest = self.latest.max(d.last);
            let forgot = self.follow.forget(&mut d);
            let mut s = Slot::new(d);
            if forgot {
                // From the files too, and soon.
                s.unsaved = Some(now);
                self.hurry = Some(now);
            }
            self.days.insert(s.day.day, s);
        }
        self.loaded = (self.latest != i64::MIN).then_some((self.latest, now));
        self.folded = None;
    }

    /// Tells the time by this machine's clock, and lets go of what is too old by
    /// it. A clock that was put back is believed here, but not in [`Store::see`]:
    /// there, `wall` can be that of an older file.
    pub fn clock(&mut self, wall: i64, now: Instant) {
        self.wall = wall;
        self.fold(now);
    }

    /// Whether something can have happened at `t`, by the clock and never by
    /// what other events say.
    fn believed(&self, t: i64, wall: i64, now: Instant) -> bool {
        if t <= wall.saturating_add(AHEAD) {
            return true;
        }
        // The clock of a small machine may be behind after a start. Then the time
        // goes on from where the files end, as fast as this machine runs. Only
        // near there, or a file from the far future would open all days until
        // then.
        self.loaded.is_some_and(|(last, at)| {
            let gone = now.saturating_duration_since(at).as_micros();
            let last = last.saturating_add(i64::try_from(gone).unwrap_or(i64::MAX));
            let near = last.saturating_sub(DAY)..=last.saturating_add(AHEAD);
            last > self.wall.saturating_add(AHEAD) && near.contains(&t)
        })
    }

    /// The day by which others are too old. Nothing goes because of a time ahead
    /// of the clock.
    fn today(&self) -> i64 {
        day_of(self.latest.min(self.wall))
    }

    /// Where the series end for whoever reads them. There can be days in the files
    /// from when the clock was wrong.
    fn end(&self) -> i64 {
        let most = match self.wall {
            i64::MIN => self.latest,
            w => self.latest.min(w.saturating_add(AHEAD)),
        };
        let last = self.days.range(..=day_of(most)).next_back();
        last.map_or(most, |(_, s)| s.day.last.min(most))
    }

    /// The days up to that.
    fn past(&self) -> impl Iterator<Item = (&i64, &Slot)> {
        self.days.range(..=day_of(self.end()))
    }

    /// Takes in an event: line number `line.1` of the input `line.0`, written by
    /// `source`. `wall` is the time by this machine's clock, and `now` must not
    /// be later than this call. Returns whether its time was believed.
    pub fn see(
        &mut self,
        line: (&str, u64),
        source: &str,
        e: &Event,
        wall: i64,
        now: Instant,
    ) -> bool {
        let Some(t) = e.ts_micros else {
            self.no_time += 1;
            return false;
        };
        let end = e.end_micros.filter(|end| *end > t);
        self.take(line, source, (t, end), true, wall, now, |s| {
            let mut all = facts(e, &s.set, &s.site, &s.follow);
            // That there was one says nothing about anybody.
            all.push(Fact {
                key: Key::Stream(source.into(), tw_event::clean(&e.kind, 32)),
                strong: true,
                vlan: None,
                adds: vec![(Feature::Events, 1)],
                at_end: true,
                marks: &[mark::THERE],
                signs: &[],
                addr: None,
            });
            (all, hints(e, &s.set, &s.site, &s.follow))
        })
    }

    /// Takes in what a capture tool says of itself at time `t`: the packets it
    /// has seen since it said so before, if it tells. If there were none it was
    /// deaf, and that is no sign that all was quiet.
    pub fn said(
        &mut self,
        line: (&str, u64),
        source: &str,
        (t, packets): (i64, Option<u64>),
        wall: i64,
        now: Instant,
    ) -> bool {
        let alive = packets != Some(0);
        self.take(line, source, (t, None), alive, wall, now, |_| {
            let fact = |n| Fact {
                key: Key::Sensor(source.into()),
                strong: true,
                vlan: None,
                adds: vec![(Feature::Packets, n)],
                at_end: false,
                marks: &[mark::THERE],
                signs: &[],
                addr: None,
            };
            (packets.map(fact).into_iter().collect(), vec![])
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn take(
        &mut self,
        (input, line): (&str, u64),
        source: &str,
        (t, end): (i64, Option<i64>),
        alive: bool,
        wall: i64,
        now: Instant,
        what: impl FnOnce(&Store) -> (Vec<Fact>, Vec<Hint>),
    ) -> bool {
        self.wall = self.wall.max(wall);
        if !self.believed(t, wall, now) {
            self.ahead += 1;
            return false;
        }
        let end = end.filter(|e| self.believed(*e, wall, now));
        self.latest = self.latest.max(end.unwrap_or(t));
        self.fold(now);
        let today = self.today();
        let oldest = today - i64::from(self.set.days);
        // A connection is written down when it is over, so the tool was at work
        // both when it began and when it ended. The end can be recent enough
        // when the beginning is not.
        let both = [Some(t), end].into_iter().flatten();
        for at in both.filter(|at| day_of(*at) > oldest) {
            let s = self.slot(day_of(at));
            let later = at > s.day.last;
            s.day.last = s.day.last.max(at);
            if alive && s.day.mark(source, at.rem_euclid(DAY)) || later {
                s.unsaved.get_or_insert(now);
            }
        }
        // Each of the two days stands by itself, so each knows whether it has
        // counted its part of the line.
        let end = end.unwrap_or(t);
        let noted = self.set.quiet.enabled;
        let fresh = |s: &mut Store, d: i64| {
            if d <= oldest {
                return false;
            }
            let s = s.slot(d);
            if s.day.seen(input, line) {
                return false;
            }
            s.unsaved.get_or_insert(now);
            if !noted {
                // What is only noted of a part of the day is of no use.
                s.day.extra = None;
            }
            true
        };
        let begins = fresh(self, day_of(t));
        let ends = if day_of(end) == day_of(t) {
            begins
        } else {
            fresh(self, day_of(end))
        };
        if day_of(t) <= oldest {
            self.too_old += 1;
        } else if !begins {
            self.seen_before += 1;
        }
        if !begins && !ends {
            return true;
        }
        let (facts, hints) = what(self);
        for f in facts {
            let (t, counts) = if f.at_end { (end, ends) } else { (t, begins) };
            let d = day_of(t);
            let by_minute = today - d <= i64::from(self.set.minute_days);
            let paired = today - d < i64::from(self.set.pair_days);
            if !counts || f.key.kind() == Kind::Pair && !paired {
                continue;
            }
            let there = |s: &Slot| s.day.records.contains_key(&f.key);
            let known = self.days.get(&d).is_some_and(there);
            let before = if known { 0 } else { self.before(&f.key, d) };
            if let Some(s) = self.days.get_mut(&d) {
                s.day
                    .add(&f, t.rem_euclid(DAY), &self.set, by_minute, before);
            }
        }
        if let Some(s) = self.days.get_mut(&day_of(t)).filter(|_| begins) {
            for h in &hints {
                s.day.hint(h, t.rem_euclid(DAY), &self.set);
            }
        }
        true
    }

    /// On how many days before this one somebody was there.
    fn before(&self, k: &Key, day: i64) -> u16 {
        let there = |s: &&Slot| s.day.records.contains_key(k);
        self.days.range(..day).map(|x| x.1).filter(there).count() as u16
    }

    fn slot(&mut self, day: i64) -> &mut Slot {
        let follow = &self.follow;
        let noted = self.set.quiet.enabled;
        let new = || {
            let mut d = Day::new(day, follow.clone());
            d.extra = noted.then(Extra::default);
            Slot::new(d)
        };
        self.days.entry(day).or_insert_with(new)
    }

    /// Lets go of what is too old.
    fn fold(&mut self, now: Instant) {
        let today = self.today();
        if self.latest.min(self.wall) == i64::MIN || self.folded == Some(today) {
            return;
        }
        self.folded = Some(today);
        let oldest = today - i64::from(self.set.days);
        while let Some(d) = self.days.first_entry().filter(|d| *d.key() <= oldest) {
            self.remove.push(*d.key());
            d.remove();
        }
        for s in self.days.values_mut() {
            if s.day.fold(today, &self.set) {
                s.unsaved.get_or_insert(now);
            }
        }
    }

    /// The highest number of a line of this input that was counted.
    pub fn last_line(&self, input: &str) -> u64 {
        let of = |s: &Slot| s.day.lines.get(input).copied();
        self.days.values().filter_map(of).max().unwrap_or(0)
    }

    /// Everybody of whom there is something, in order.
    pub fn keys(&self) -> Vec<Key> {
        let all = self.days.values().flat_map(|s| s.day.records.keys());
        let all: std::collections::BTreeSet<&Key> = all.collect();
        all.into_iter().cloned().collect()
    }

    /// The time of the latest event, but not one ahead of the clock.
    pub fn latest(&self) -> Option<i64> {
        (self.latest != i64::MIN).then_some(self.end())
    }

    pub(crate) fn witnesses(&self) -> &[Witness] {
        &self.site.witnesses
    }

    /// Whether an address is one of ours.
    pub(crate) fn inside(&self, a: IpAddr) -> bool {
        self.site.internal.iter().any(|n| n.contains(&a))
    }

    fn work(&self, name: &str, silent_secs: u64) -> Option<Work> {
        let most = i64::try_from(silent_secs / 60).unwrap_or(i64::MAX).max(1);
        let mut w: Option<Work> = None;
        for (d, s) in &self.days {
            for (i, bits) in s.day.heard.get(name).into_iter().flatten().enumerate() {
                let mut bits = *bits;
                while bits != 0 {
                    let m = d * 1440 + i as i64 * 64 + i64::from(bits.trailing_zeros());
                    bits &= bits - 1;
                    let w = w.get_or_insert(Work {
                        first: m,
                        last: m,
                        gone: vec![],
                    });
                    if m - w.last > most {
                        w.gone.push((w.last + 1, m - 1));
                    }
                    w.last = m;
                }
            }
        }
        w
    }

    /// When those were at work who would have seen events of this kind.
    pub(crate) fn cover(&self, k: &Key) -> Cover {
        let tool = match k.kind() {
            Kind::Host | Kind::Pair | Kind::Sensor => self.set.network_from.source(),
            Kind::Fingerprint | Kind::FingerprintAt => self.set.fingerprints_from.source(),
            Kind::Account | Kind::Agent | Kind::AccountAt => Source::Wazuh,
            // Of one source, whatever it writes.
            Kind::Stream => Source::Zeek,
        };
        let all = self.site.witnesses.iter();
        let all = all.filter(|w| match k {
            Key::Stream(name, _) => w.name == *name,
            _ => w.tools.contains(&tool),
        });
        Cover(
            all.filter_map(|w| self.work(&w.name, w.silent_secs))
                .collect(),
        )
    }

    fn covered(&self, k: &Key) -> Arc<Cover> {
        let known = self.covers.get(&k.kind()).cloned();
        known.unwrap_or_else(|| Arc::new(self.cover(k)))
    }

    /// Whether somebody without a record on this day may have been turned away.
    pub(crate) fn may_be_missing(&self, k: &Key, d: i64, s: &Slot) -> bool {
        self.turned_away(k, d, s, false)
    }

    /// The same for one that did something for which a lone packet is not enough. It has a better place
    /// than any forged one that was not there on more days.
    pub(crate) fn turned_away(&self, k: &Key, d: i64, s: &Slot, proved: bool) -> bool {
        let lost = s.day.lost.get(&k.kind());
        lost.is_some_and(|l| l.best >= (self.before(k, d), proved))
    }

    /// Counts by hour, from the first hour in which it was seen to the last one
    /// that is over. `None` if it is not known or has no such feature.
    pub fn hours(&self, k: &Key, f: Feature) -> Option<Series> {
        self.hours_from(k, f, None)
    }

    /// The same from a given time on, also if there is nothing of it, or not yet.
    pub(crate) fn hours_from(&self, k: &Key, f: Feature, start: Option<i64>) -> Option<Series> {
        let i = k.kind().features().iter().position(|x| *x == f)?;
        let width = 24;
        let uploads = matches!(f, Feature::Uploaded | Feature::UploadedLoosely);
        let counted = |s: &Slot| !uploads || s.day.has_uploads();
        self.read(k, start, HOUR, width, counted, |r, out| {
            for (h, n) in r.hours(k.kind()) {
                out[h as usize] = if f == Feature::Destinations {
                    different(n[i])
                } else {
                    n[i]
                };
            }
        })
    }

    /// Counts by minute, as far back as they are kept. `None` if this is not
    /// counted by minute.
    pub fn minutes(&self, k: &Key, f: Feature) -> Option<Series> {
        let i = k.kind().features().iter().position(|x| *x == f)?;
        if k.kind().is_pair() || !(self.set.minutes.contains(&f) || f == Feature::Packets) {
            return None;
        }
        let all = self.read(
            k,
            None,
            MINUTE,
            1440,
            |_| true,
            |r, out| {
                for (slot, n) in &r.minutes {
                    let slot = usize::from(*slot);
                    if slot / 1440 == i {
                        out[slot % 1440] = u64::from(*n);
                    }
                }
            },
        )?;
        let first = day_of(self.end()) - i64::from(self.set.minute_days);
        Some(all.between(first * DAY, i64::MAX - all.step))
    }

    /// `width` values a day, which `put` takes from a record. From `start` on, or from
    /// when it was first seen.
    #[allow(clippy::too_many_arguments)]
    fn read(
        &self,
        k: &Key,
        start: Option<i64>,
        step: i64,
        width: usize,
        counted: impl Fn(&Slot) -> bool,
        put: impl Fn(&Record, &mut [u64]),
    ) -> Option<Series> {
        let first = |(d, s): (&i64, &Slot)| {
            let r = s.day.records.get(k)?;
            Some(d * DAY + r.hours.first().map_or(0, |h| *h as i64) * HOUR)
        };
        let start = start.or_else(|| self.days.iter().find_map(first))?;
        let end = self.end().div_euclid(step) * step;
        let cover = self.covered(k);
        let mut values = Vec::new();
        for d in day_of(start)..=day_of(end) {
            let s = self.days.get(&d);
            let r = s.and_then(|s| s.day.records.get(k));
            let sure = match (s, r) {
                (Some(s), _) if !counted(s) => false,
                (_, Some(r)) => !r.partly,
                (Some(s), None) => !self.may_be_missing(k, d, s),
                (None, None) => false,
            };
            let mut day = vec![0; width];
            if let Some(r) = r {
                put(r, &mut day);
            }
            let written = |i: usize| {
                let h = (i as i64 * step / HOUR) as u64;
                r.is_some_and(|r| r.hours(k.kind()).any(|x| x.0 as u64 == h))
            };
            for (i, n) in day.into_iter().enumerate() {
                let t = d * DAY + i as i64 * step;
                if t < start || t >= end {
                    continue;
                }
                let known = match k {
                    // It says itself that it saw nothing.
                    Key::Sensor(_) => written(i),
                    _ => cover.known(t / MINUTE, (t + step) / MINUTE - 1),
                };
                values.push((sure && known).then_some(n));
            }
        }
        Some(Series {
            start,
            step,
            values,
        })
    }

    /// The kept times of a pair in microseconds, in order.
    pub fn times(&self, k: &Key) -> Vec<i64> {
        let mut out = Vec::new();
        for (d, s) in self.past() {
            let r = s.day.records.get(k);
            let times = r.map_or(&[][..], |r| &r.times);
            out.extend(times.iter().map(|t| d * DAY + i64::from(*t) * 1000));
        }
        out
    }

    /// The time between one contact of a pair and the next, in seconds, with the
    /// time of the second. Only where it is certain that there was none between
    /// them: not over a time that is unknown, and not where times were dropped.
    pub fn gaps(&self, k: &Key) -> Vec<(i64, f64)> {
        let cover = self.cover(k);
        let mut out = Vec::new();
        let mut last: Option<i64> = None;
        for (d, s) in self.past() {
            let Some(r) = s.day.records.get(k) else {
                if self.may_be_missing(k, *d, s) {
                    last = None;
                }
                continue;
            };
            let all: u64 = r.hours(k.kind()).map(|h| h.1[0]).sum();
            if r.partly || all > r.times.len() as u64 {
                last = None;
            }
            for t in &r.times {
                let t = d * DAY + i64::from(*t) * 1000;
                if let Some(l) = last.filter(|l| cover.known(l / MINUTE, t / MINUTE)) {
                    out.push((t, (t - l) as f64 / SECOND as f64));
                }
                last = Some(t);
            }
        }
        out
    }

    /// All that is kept, but for who was there first, in one form for each
    /// content. For tests that compare.
    pub fn dump(&self) -> Value {
        let mut out = serde_json::Map::new();
        for (d, s) in &self.days {
            let mut all: Vec<_> = s.day.records.iter().collect();
            all.sort_unstable_by_key(|x| x.0);
            let one = |(k, r): (&Key, &Arc<Record>)| {
                json!([
                    k.to_string(),
                    r.strong,
                    r.partly,
                    r.hours,
                    r.minutes,
                    r.times,
                    r.vlans,
                    r.slots,
                    r.signs,
                    r.addr
                ])
            };
            let all: Vec<Value> = all.into_iter().map(one).collect();
            let v = json!({"heard": s.day.heard, "lost": !s.day.lost.is_empty(), "all": all,
                "extra": s.day.extra});
            out.insert(d.to_string(), v);
        }
        out.into()
    }

    /// Numbers only: it is stored in the index.
    pub fn status(&self) -> Value {
        let today = self.past().last().map(|x| x.1);
        let mut kinds = serde_json::Map::new();
        for k in Kind::ALL {
            let n = |s: &Slot| s.day.records.keys().filter(|x| x.kind() == k).count();
            let lost = self.days.values().filter_map(|s| s.day.lost.get(&k));
            let (events, made_way) = lost.fold((0, 0), |a, l| (a.0 + l.events, a.1 + l.made_way));
            let full = |s: &&Slot| s.day.lost.contains_key(&k);
            let v = json!({
                "places": Some(self.set.places(k)).filter(|n| *n != usize::MAX),
                "today": today.map_or(0, n),
                "events_without_room": events,
                "made_way": made_way,
                "days_without_room": self.days.values().filter(full).count(),
            });
            kinds.insert(k.name().into(), v);
        }
        let noted = self.set.quiet.enabled.then(|| {
            let all = self.days.values().filter_map(|s| s.day.extra.as_ref());
            let lost: u64 = all.map(|e| e.sizes().2).sum();
            let now = today.and_then(|s| s.day.extra.as_ref());
            let (names, contacts, _) = now.map_or((0, 0, 0), Extra::sizes);
            json!({"names": names, "contacts": contacts, "contacts_without_room": lost})
        });
        json!({
            "noted_for_quiet_devices": noted,
            "days": self.days.len(),
            "kinds": kinds,
            "lines_seen_before": self.seen_before,
            "clock_ahead": self.ahead,
            "too_old": self.too_old,
            "without_time": self.no_time,
            "unreadable_files": self.unreadable_files,
            "save_errors": self.save_errors,
        })
    }
}
