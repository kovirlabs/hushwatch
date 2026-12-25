//! What is remembered of contacts, and which of them are a rhythm.

use super::Settings;
use super::contact::{Contact, What};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use tw_event::proto;
use tw_rhythm::{By, Search, find};

pub(super) const SECOND: i64 = 1_000_000;
pub(super) const HOUR: i64 = 3600 * SECOND;
pub(super) const DAY: i64 = 24 * HOUR;
/// An event dated further ahead of the clock than this is not used.
const AHEAD: i64 = 300 * SECOND;
/// The latest times kept of a group.
pub(super) const KEPT: usize = 128;
/// Without a contact for this many times the longest period, a group is let go.
const PATIENCE: i64 = 3;
/// How near two periods must be to be the same: in one group, and in two groups
/// that share their destinations.
const SAME: f64 = 0.25;
const SAME_ELSEWHERE: f64 = 0.1;
/// Different rhythms remembered of a group.
const RHYTHMS: usize = 8;
/// Original events kept of a group that may become a rhythm, bytes of each, and
/// of all together.
const EVENTS: usize = 3;
const EVENT_BYTES: usize = 2 << 10;
const ALL_EVENTS: usize = 8 << 20;
/// Contacts shown in a report.
const SHOWN: usize = 20;

/// Whose contacts are looked at together. What nobody answered is apart from
/// what was: a single packet is enough to make up the first, and so could spoil a
/// rhythm in the other. Whoever forges both sides of a connection can still do
/// that.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Key {
    pub from: IpAddr,
    pub what: What,
    pub answered: bool,
}

impl fmt::Display for What {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            What::Print(p) => write!(f, "TLS client {p}"),
            What::Address(a, p, port) => {
                let name = match *p {
                    proto::TCP => "tcp",
                    proto::UDP => "udp",
                    proto::ICMP | proto::ICMP6 => "icmp",
                    _ => "protocol",
                };
                write!(f, "{a} {name}")?;
                match port {
                    Some(n) => write!(f, " {n}"),
                    None if name == "protocol" => write!(f, " {p}"),
                    None => Ok(()),
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// It was there while the usual was learned.
    Usual,
    New,
    /// Several devices use this address.
    Common,
    /// Another group of this device has the same contacts.
    Same,
}

/// A rhythm that was found in a group.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Found {
    pub state: State,
    /// It is in the index, or need not be.
    pub told: bool,
    /// Time of the contact with which it was found.
    pub at: i64,
    /// The last time it was found again.
    pub latest: i64,
    pub period: f64,
    pub spread: f64,
    pub by_gaps: bool,
    pub surprise: f64,
    pub beats: usize,
    pub first: i64,
    pub last: i64,
    /// Different addresses asked.
    pub addresses: usize,
    /// For the report, until it is told.
    pub values: Vec<String>,
    pub events: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub(super) struct Group {
    #[serde(flatten)]
    pub key: Key,
    /// In order of time.
    beats: Vec<(i64, IpAddr)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub found: Vec<Found>,
    /// Beats since it was last looked at.
    new: usize,
    #[serde(skip)]
    events: Vec<String>,
}

/// An address outside that devices were connected to, as far as the sensor can tell.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Place {
    /// Who, on how many days, and the last of these.
    devices: Vec<(IpAddr, u16, i64)>,
}

#[derive(Clone, Copy, Debug, Default)]
struct Used {
    groups: usize,
    beats: usize,
}

/// Numbers for the status.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Counts {
    pub contacts: u64,
    pub not_used: BTreeMap<&'static str, u64>,
    pub seen_before: u64,
    pub clock_ahead: u64,
    pub too_old: u64,
    pub looks: u64,
    pub without_room: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub(super) struct Table {
    /// The number of the last line of each input that is in here.
    pub lines: BTreeMap<String, u64>,
    /// The latest time in an event that is not ahead of the clock.
    pub latest: i64,
    /// Different days on which there were contacts, and the last one.
    pub days: u32,
    last_day: i64,
    /// When the learning was over, and whether that was told.
    pub learned_at: Option<i64>,
    pub learned_told: bool,
    /// Contacts of a day for which there was no room.
    pub full: Option<Full>,
    #[serde(with = "as_list")]
    pub groups: BTreeMap<Key, Group>,
    places: Vec<(IpAddr, Place)>,
    /// The day of the last reports, how many, and how many were too many.
    pub sent: Sent,
    /// Everything below is made again after a start.
    #[serde(skip)]
    index: BTreeMap<IpAddr, Place>,
    #[serde(skip)]
    used: BTreeMap<(bool, Option<IpAddr>), Used>,
    #[serde(skip)]
    event_bytes: usize,
    #[serde(skip)]
    swept: i64,
    #[serde(skip)]
    pub counts: Counts,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(super) struct Full {
    pub day: i64,
    pub contacts: u64,
    pub told: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(super) struct Sent {
    pub day: i64,
    pub alone: usize,
    pub joined: usize,
    /// Of these, the first few.
    pub values: Vec<String>,
}

/// JSON has only text for names of fields.
mod as_list {
    use super::{Group, Key};
    use serde::{Deserialize, Deserializer, Serializer};
    use std::collections::BTreeMap;

    pub fn serialize<S: Serializer>(m: &BTreeMap<Key, Group>, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(m.values())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<Key, Group>, D::Error> {
        let all = Vec::<Group>::deserialize(d)?;
        Ok(all.into_iter().map(|g| (g.key.clone(), g)).collect())
    }
}

pub(super) fn day_of(t: i64) -> i64 {
    t.div_euclid(DAY)
}

fn date(t: i64) -> String {
    let t = jiff::Timestamp::from_microsecond(t).unwrap_or_default();
    t.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()
}

fn near(a: f64, b: f64, by: f64) -> bool {
    a.max(b) <= a.min(b) * (1.0 + by)
}

impl Table {
    /// Before a table is written.
    pub fn pack(&mut self) {
        self.places = std::mem::take(&mut self.index).into_iter().collect();
    }

    /// After it was written or read.
    pub fn unpack(&mut self) {
        self.index = std::mem::take(&mut self.places).into_iter().collect();
    }

    /// After a start.
    pub fn count(&mut self) {
        self.used.clear();
        let all: Vec<(Key, usize)> = (self.groups.values())
            .map(|g| (g.key.clone(), g.beats.len()))
            .collect();
        for (k, n) in all {
            self.use_more(&k, 1, n as isize);
        }
    }

    fn use_more(&mut self, k: &Key, groups: isize, beats: isize) {
        for who in [None, Some(k.from)] {
            let u = self.used.entry((k.answered, who)).or_default();
            u.groups = u.groups.saturating_add_signed(groups);
            u.beats = u.beats.saturating_add_signed(beats);
            if u.groups == 0 {
                self.used.remove(&(k.answered, who));
            }
        }
    }

    /// Whether there is room for one more. What was not answered has a quarter of
    /// all places, and one device gets a quarter of each part.
    fn room(&self, k: &Key, set: &Settings, new_group: bool) -> bool {
        let part = |all: usize| {
            let quarter = all / 4;
            if k.answered { all - quarter } else { quarter }
        };
        let of = |who| {
            let u = self.used.get(&(k.answered, who));
            u.copied().unwrap_or_default()
        };
        let fits = |u: Used, share: usize| {
            u.beats < part(set.beats) / share && (!new_group || u.groups < part(set.groups) / share)
        };
        fits(of(None), 1) && fits(of(Some(k.from)), 4)
    }

    pub fn learning(&self, set: &Settings) -> bool {
        self.days <= set.learn_days
    }

    /// Whether enough devices were connected to this address, on enough
    /// days each.
    fn common(&self, a: IpAddr, set: &Settings) -> bool {
        self.index.get(&a).is_some_and(|p| {
            let often = p.devices.iter().filter(|d| d.1 >= set.common_days);
            often.count() >= set.common_devices
        })
    }

    /// Notes who was connected to where. If there is no room, an address
    /// counts as rare.
    fn note(&mut self, c: &Contact, set: &Settings) {
        let day = day_of(c.at);
        if !self.index.contains_key(&c.to) {
            // The older ones go. That can only add reports.
            for keep in [30, 7, 1, 0] {
                if self.index.len() < set.destinations {
                    break;
                }
                let after = day_of(self.latest) - keep;
                self.index
                    .retain(|_, p| p.devices.iter().any(|d| d.2 > after));
            }
        }
        let p = self.index.entry(c.to).or_default();
        let room = p.devices.len() < set.common_devices;
        match p.devices.iter_mut().find(|d| d.0 == c.from) {
            Some(d) if day > d.2 => (d.1, d.2) = (d.1.saturating_add(1), day),
            Some(_) => {}
            None if room => p.devices.push((c.from, 1, day)),
            // Somebody who was there more often has the place.
            None => {
                let least = p.devices.iter_mut().min_by_key(|d| (d.1, d.2));
                if let Some(d) = least.filter(|d| d.1 == 1 && d.2 < day) {
                    *d = (c.from, 1, day);
                }
            }
        }
    }

    /// Lets go of what cannot become a rhythm any more.
    pub fn sweep(&mut self, set: &Settings) {
        if self.latest - self.swept < HOUR {
            return;
        }
        self.swept = self.latest;
        let old = self.latest - PATIENCE * set.longest_secs * SECOND;
        let forget = self.latest - i64::from(set.forget_days) * DAY;
        let over = |g: &Group| {
            let last = g.beats.last().map_or(i64::MIN, |b| b.0);
            let told = g.found.iter().all(|f| f.told);
            last < old && (g.found.is_empty() || told && last < forget)
        };
        let gone: Vec<Key> = (self.groups.values())
            .filter(|g| over(g))
            .map(|g| g.key.clone())
            .collect();
        for k in gone {
            if let Some(g) = self.groups.remove(&k) {
                self.event_bytes -= g.events.iter().map(String::len).sum::<usize>();
                self.use_more(&k, -1, -(g.beats.len() as isize));
            }
        }
    }

    /// Takes in a contact. `text` is the event, for the report.
    pub fn add(&mut self, c: &Contact, set: &Settings, wall: i64, text: impl Fn(usize) -> String) {
        if c.at > wall.saturating_add(AHEAD) {
            self.counts.clock_ahead += 1;
            return;
        }
        self.latest = self.latest.max(c.at.min(wall));
        if c.at < self.latest - PATIENCE * set.longest_secs * SECOND {
            self.counts.too_old += 1;
            return;
        }
        self.counts.contacts += 1;
        let day = day_of(self.latest);
        if day > self.last_day {
            self.last_day = day;
            self.days = self.days.saturating_add(1);
            if !self.learning(set) && self.learned_at.is_none() {
                self.learned_at = Some(self.latest);
            }
        }
        self.sweep(set);
        if c.proved {
            self.note(c, set);
        }
        let k = Key {
            from: c.from,
            what: c.what.clone(),
            answered: c.answered,
        };
        let there = self.groups.get(&k);
        let full = there.is_some_and(|g| g.beats.len() >= KEPT);
        if !full && !self.room(&k, set, there.is_none()) {
            // Without room for more, a group goes on with the times it has.
            if there.is_none_or(|g| g.beats.len() < set.least_beats) {
                self.no_room();
                return;
            }
        }
        let room = !full && self.room(&k, set, there.is_none());
        if there.is_none() {
            self.use_more(&k, 1, 0);
        }
        let g = self.groups.entry(k.clone()).or_insert_with(|| Group {
            key: k.clone(),
            beats: vec![],
            found: vec![],
            new: 0,
            events: vec![],
        });
        // One beat, or the same connection told by another tool.
        let i = g.beats.partition_point(|b| b.0 < c.at);
        let close = |b: Option<&(i64, IpAddr)>| {
            b.is_some_and(|b| (b.0 - c.at).abs() < SECOND && b.1 == c.to)
        };
        if close(i.checked_sub(1).and_then(|i| g.beats.get(i))) || close(g.beats.get(i)) {
            return;
        }
        g.beats.insert(i, (c.at, c.to));
        g.new += 1;
        if !room {
            g.beats.remove(0);
        }
        let n = g.beats.len();
        if n + EVENTS >= set.least_beats {
            let new = text(EVENT_BYTES);
            let old = match g.events.len() {
                EVENTS => g.events.remove(0).len(),
                _ => 0,
            };
            self.event_bytes -= old;
            if self.event_bytes + new.len() <= ALL_EVENTS {
                self.event_bytes += new.len();
                g.events.push(new);
            }
        }
        // More seldom the more there are, so that the cost for each stays small.
        // And not while they lie closer together than any rhythm would.
        let span = g.beats[n - 1].0 - g.beats[0].0;
        let least = (set.least_beats as i64 - 1) * set.shortest_secs * SECOND;
        let look = n >= set.least_beats && g.new * 16 >= n && span >= least;
        if look {
            g.new = 0;
        }
        if room {
            self.use_more(&k, 0, 1);
        }
        if look {
            self.look(&k, c.at, set);
        }
    }

    fn no_room(&mut self) {
        self.counts.without_room += 1;
        let day = day_of(self.latest);
        let f = self.full.get_or_insert_default();
        if f.day != day {
            *f = Full {
                day,
                ..Full::default()
            };
        }
        f.contacts += 1;
    }

    /// The contacts of a group that count: with a fingerprint, only those to
    /// addresses that few devices use.
    fn rare(&self, k: &Key, set: &Settings) -> Vec<(i64, IpAddr)> {
        let print = matches!(k.what, What::Print(_));
        let all = self.groups.get(k).map_or(&[][..], |g| &g.beats);
        let all = all.iter().filter(|b| !print || !self.common(b.1, set));
        all.copied().collect()
    }

    fn look(&mut self, k: &Key, at: i64, set: &Settings) {
        self.counts.looks += 1;
        let s = Search {
            shortest: set.shortest_secs as f64,
            longest: set.longest_secs as f64,
            least: set.least_beats,
            surprise: set.surprise,
        };
        let mut beats = self.rare(k, set);
        let mut found = search(&beats, &s);
        let mut whose = k.clone();
        // A server that answers only at times leaves its rhythm in two groups.
        // What they say together is no better than the weaker one.
        if found.is_none() {
            let other = Key {
                answered: !k.answered,
                ..k.clone()
            };
            if self.groups.contains_key(&other) {
                beats.extend(self.rare(&other, set));
                beats.sort_unstable();
                found = search(&beats, &s);
                whose.answered = false;
            }
        }
        let Some(r) = found else { return };
        if !self.groups.contains_key(&whose) {
            return;
        }
        // Known in this group, or in one that is harder to forge.
        for answered in [true, false] {
            if whose.answered && !answered {
                continue;
            }
            let k = Key {
                answered,
                ..whose.clone()
            };
            let known = self.groups.get_mut(&k).and_then(|g| {
                let mut all = g.found.iter_mut();
                all.find(|f| near(f.period, r.period, SAME))
            });
            if let Some(f) = known {
                f.latest = f.latest.max(at);
                return;
            }
        }
        beats.retain(|b| (r.first..=r.last).contains(&b.0));
        let mut to: Vec<IpAddr> = beats.iter().map(|b| b.1).collect();
        to.sort_unstable();
        to.dedup();
        let common = matches!(whose.what, What::Address(a, ..) if self.common(a, set));
        let state = if common {
            State::Common
        } else if self.same_elsewhere(&whose, r.period, &to) {
            State::Same
        } else if self.learning(set) {
            State::Usual
        } else {
            State::New
        };
        let show = |b: &(i64, IpAddr)| format!("{} {}", date(b.0), b.1);
        let new = state == State::New;
        let values = beats.iter().rev().take(SHOWN).rev().map(show);
        let at = self.free_time(whose.from, at);
        let Some(g) = self.groups.get_mut(&whose) else {
            return;
        };
        if g.found.len() >= RHYTHMS {
            // The one that was not there for the longest time.
            let told = g.found.iter().enumerate().filter(|f| f.1.told);
            let Some((i, _)) = told.min_by_key(|f| f.1.latest) else {
                return;
            };
            g.found.remove(i);
        }
        g.found.push(Found {
            state,
            told: !new,
            at,
            latest: at,
            period: r.period,
            spread: r.spread,
            by_gaps: r.by == By::Gaps,
            surprise: r.surprise,
            beats: r.beats,
            first: r.first,
            last: r.last,
            addresses: to.len(),
            values: if new { values.collect() } else { vec![] },
            events: if new { g.events.clone() } else { vec![] },
        });
    }

    /// Reports are told apart by device and time, so no two have the same.
    fn free_time(&self, from: IpAddr, mut at: i64) -> i64 {
        let of = self.of(from).flat_map(|g| g.found.iter().map(|f| f.at));
        let taken: Vec<i64> = of.collect();
        while taken.contains(&at) {
            at += 1;
        }
        at
    }

    /// All groups of a device.
    fn of(&self, from: IpAddr) -> impl Iterator<Item = &Group> {
        let first = Key {
            from,
            what: What::Address(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0, None),
            answered: false,
        };
        self.groups
            .range(first..)
            .map(|g| g.1)
            .take_while(move |g| g.key.from == from)
    }

    /// Whether another group of the device has this rhythm with all of these
    /// addresses. One that is easier to forge does not count.
    fn same_elsewhere(&self, k: &Key, period: f64, to: &[IpAddr]) -> bool {
        self.of(k.from).any(|g| {
            g.key != *k
                && g.key.answered >= k.answered
                && g.found.iter().any(|f| {
                    matches!(f.state, State::New | State::Usual)
                        && near(f.period, period, SAME_ELSEWHERE)
                })
                && to.iter().all(|a| g.beats.iter().any(|b| b.1 == *a))
        })
    }

    pub fn sizes(&self) -> (usize, usize, usize) {
        let beats = self.groups.values().map(|g| g.beats.len()).sum();
        (self.groups.len(), beats, self.index.len())
    }
}

fn search(beats: &[(i64, IpAddr)], s: &Search) -> Option<tw_rhythm::Rhythm> {
    if beats.len() < s.least {
        return None;
    }
    let at: Vec<i64> = beats.iter().map(|b| b.0).collect();
    find(&at, s)
}
