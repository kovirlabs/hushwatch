//! Devices that do not take part in the ordinary noise of a network (S5): they connect
//! to addresses that nobody looked up, or stop announcing themselves or setting their
//! clock while they are there. It only listens.
//!
//! **What is noted**, only while this is switched on, and in fields of their own: a day
//! without them is unknown to these rules, and nothing changes for any other rule.
//!
//! - Addresses that have a name: one that was in the answer to anybody's lookup, or that
//!   somebody asked by name over TLS or HTTP. Whose lookup it was is not kept. A resolver
//!   or a cache may ask for all others, so it would not tell much.
//! - For each device, in which slots it began exchanges with which address outside. As
//!   everywhere here an exchange is one over TCP in which both sides sent data. So calls,
//!   VPNs, QUIC, and anything else over UDP do not count.
//! - The slots in which it sent mDNS or SSDP, and in which a time server answered it.
//!
//! **Each device is held against its own past only.** The three findings are three rules,
//! and are never added up.

use crate::absence::{Findings, Judged, Silence, View, Watched, What};
use crate::day::Day;
use crate::facts::{conn, single, within};
use crate::follow::Follow;
use crate::habit::{SLOT, STILL_NEWS, day_of_slot, highest_usual};
use crate::job::first_of;
use crate::key::{DAY_SLOTS, Key, SLOT_WORDS, mark, mix, sign};
use crate::{DAY, HOUR, Store};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use tw_event::{Event, Source, proto};

/// Slots of a day, as bits.
pub(crate) type Bits = [u64; SLOT_WORDS];

const HOUR_SLOTS: usize = (HOUR / SLOT) as usize;
/// Bits for the names for which there is no room: 128 KiB.
const CROWD: usize = 1 << 20;
/// If nobody listened for so many slots, lookups may have been missed ...
const DEAF: usize = 3;
/// ... and for so many more it is not known what an address was called.
const AFTER: usize = DAY_SLOTS as usize;
/// Days with connections, or with time servers, before a device is known.
const ENOUGH_DAYS: u32 = 7;
const NTP: u16 = 123;
const MDNS: u16 = 5353;
const SSDP: u16 = 1900;
/// DNS, and DNS over TLS: a DNS server itself is not looked up.
const DNS: [u16; 2] = [53, 853];

/// The settings, `[quiet_devices]` in the engine's configuration. It needs `[series]`
/// and `[absence]`.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Settings {
    pub enabled: bool,
    /// Each of the three by itself.
    pub lookups: bool,
    pub announcements: bool,
    pub time: bool,
    /// A lookup explains connections on its own day and so many days after it.
    pub within_days: u32,
    /// Slots of five minutes on a day in which a device has to begin unexplained
    /// connections, at the least ...
    pub least_slots: u32,
    /// ... and so many times as many as is usual for it.
    pub factor: u32,
    /// A device never looks up if no more than this part of its slots is explained.
    pub never_share: f64,
    /// Public DNS servers. They are known by their addresses, also over HTTPS.
    pub resolvers: Vec<IpAddr>,
    /// A new time server is told if it was used in so many slots of a day.
    pub server_slots: u32,
    /// And only if the device had used no other new one for so many days.
    pub settled_days: u32,
    /// For how long names and contacts are kept.
    pub days: u32,
    /// Places for each day: addresses with a name, and pairs of a device and an
    /// address outside, of which one device gets a quarter.
    pub names: usize,
    pub contacts: usize,
}

impl Default for Settings {
    fn default() -> Self {
        let all = [
            "1.1.1.1",
            "1.0.0.1",
            "8.8.8.8",
            "8.8.4.4",
            "9.9.9.9",
            "149.112.112.112",
            "208.67.222.222",
            "208.67.220.220",
            "2606:4700:4700::1111",
            "2606:4700:4700::1001",
            "2001:4860:4860::8888",
            "2001:4860:4860::8844",
            "2620:fe::fe",
            "2620:fe::9",
            "2620:119:35::35",
            "2620:119:53::53",
        ];
        Settings {
            enabled: false,
            lookups: true,
            announcements: true,
            time: true,
            within_days: 3,
            least_slots: 12,
            factor: 3,
            never_share: 0.05,
            resolvers: all.iter().filter_map(|a| a.parse().ok()).collect(),
            server_slots: 3,
            settled_days: 14,
            days: 30,
            names: 20_000,
            contacts: 8_000,
        }
    }
}

impl Settings {
    /// Whether they make sense, and fit what they rest on.
    pub fn check(&self, series: &crate::Settings, absence: bool) -> Result<(), String> {
        for (name, n, lo, hi) in [
            ("within_days", self.within_days as usize, 1, 14),
            ("least_slots", self.least_slots as usize, 1, 288),
            ("factor", self.factor as usize, 1, 100),
            ("server_slots", self.server_slots as usize, 1, 288),
            ("settled_days", self.settled_days as usize, 1, 90),
            ("days", self.days as usize, 1, 366),
            ("names", self.names, 100, 1_000_000),
            ("contacts", self.contacts, 100, 100_000),
        ] {
            if !(lo..=hi).contains(&n) {
                return Err(format!("{name} must be {lo} to {hi}"));
            }
        }
        if !(0.0..=0.5).contains(&self.never_share) {
            return Err("never_share must be 0 to 0.5".into());
        }
        if !self.enabled {
            return Ok(());
        }
        if !series.enabled || !absence {
            return Err("it needs [series] enabled and [absence] enabled".into());
        }
        if series.network_from != crate::Tool::Zeek {
            return Err("it needs network_from = \"zeek\" under [series]".into());
        }
        let least = self.within_days + series.burn_in_days + STILL_NEWS as u32 + 2;
        if self.days < least || self.days > series.days {
            return Err(format!(
                "days must be {least} to {} with these settings of [series]",
                series.days
            ));
        }
        Ok(())
    }
}

/// What is kept of a day for these rules alone.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct Extra {
    /// Too old: names and contacts are gone.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    folded: bool,
    /// Addresses that have a name.
    names: BTreeSet<IpAddr>,
    /// Those for which there was no room, as bits. Others can share a bit, so an
    /// address may seem to have a name, but none ever seems to have none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    crowded: Vec<u64>,
    /// Slots in which a DNS server gave anybody an address.
    answers: Bits,
    reached: BTreeMap<IpAddr, BTreeMap<IpAddr, Bits>>,
    /// Contacts for which there was no room.
    #[serde(default)]
    lost: u64,
}

/// What an event says to these rules that is about no series.
pub(crate) enum Hint {
    Named(IpAddr),
    Answer,
    Reached(IpAddr, IpAddr),
}

fn crowd_bit(a: IpAddr) -> usize {
    let h = match a {
        IpAddr::V4(x) => mix(&x.octets()),
        IpAddr::V6(x) => mix(&x.octets()),
    };
    h as usize % CROWD
}

fn has(b: &Bits, i: usize) -> bool {
    b[i / 64] >> (i % 64) & 1 == 1
}

fn set_bit(b: &mut Bits, i: usize) {
    b[i / 64] |= 1 << (i % 64);
}

fn count(b: &Bits) -> u32 {
    b.iter().map(|w| w.count_ones()).sum()
}

/// Every slot no more than an hour from one in `b`, within the day.
fn near(b: &Bits) -> Bits {
    let mut out = [0; SLOT_WORDS];
    let n = DAY_SLOTS as usize;
    for i in (0..n).filter(|i| has(b, *i)) {
        (i.saturating_sub(HOUR_SLOTS)..(i + HOUR_SLOTS + 1).min(n))
            .for_each(|j| set_bit(&mut out, j));
    }
    out
}

impl Extra {
    pub(crate) fn sound(&self) -> bool {
        let day = |b: &Bits| b[SLOT_WORDS - 1] >> (DAY_SLOTS as usize % 64) == 0;
        (self.crowded.is_empty() || self.crowded.len() == CROWD / 64)
            && day(&self.answers)
            && self.reached.values().flat_map(|m| m.values()).all(day)
    }

    pub(crate) fn take(&mut self, h: &Hint, slot: usize, set: &Settings) {
        match h {
            Hint::Answer => set_bit(&mut self.answers, slot),
            Hint::Named(a) if self.names.contains(a) => {}
            Hint::Named(a) if self.names.len() < set.names => {
                self.names.insert(*a);
            }
            Hint::Named(a) => {
                self.crowded.resize(CROWD / 64, 0);
                let i = crowd_bit(*a);
                self.crowded[i / 64] |= 1 << (i % 64);
            }
            Hint::Reached(a, b) => self.reach(*a, *b, slot, set.contacts),
        }
    }

    /// If there is no room, whoever has the most makes way for one with less, so
    /// that nobody takes the places of a device with a few contacts.
    fn reach(&mut self, a: IpAddr, b: IpAddr, slot: usize, places: usize) {
        if let Some(s) = self.reached.get_mut(&a).and_then(|m| m.get_mut(&b)) {
            return set_bit(s, slot);
        }
        let own = self.reached.get(&a).map_or(0, BTreeMap::len);
        if own >= places / 4 {
            self.lost += 1;
            return;
        }
        if self.reached.values().map(BTreeMap::len).sum::<usize>() >= places {
            self.lost += 1;
            let most = self.reached.values_mut().max_by_key(|m| m.len());
            match most.filter(|m| m.len() > own + 1) {
                Some(m) => m.pop_last(),
                None => return,
            };
        }
        let mut s = [0; SLOT_WORDS];
        set_bit(&mut s, slot);
        self.reached.entry(a).or_default().insert(b, s);
    }

    /// A device that made way for another one.
    pub(crate) fn gone(&mut self, a: IpAddr) {
        self.reached.remove(&a);
    }

    fn named(&self, a: IpAddr) -> bool {
        let i = crowd_bit(a);
        let crowded = |w: &u64| w >> (i % 64) & 1 == 1;
        self.names.contains(&a) || self.crowded.get(i / 64).is_some_and(crowded)
    }

    /// Lets go of what is too old. Returns whether there was anything.
    pub(crate) fn fold(&mut self) -> bool {
        let new = !self.folded;
        if new {
            *self = Extra {
                folded: true,
                ..Extra::default()
            };
        }
        new
    }

    /// Whether anybody or any address is in it that `stays` does not let stay.
    pub(crate) fn any_but(&self, stays: impl Fn(IpAddr, IpAddr) -> bool) -> bool {
        let mut all = self.reached.iter();
        all.any(|(a, m)| m.keys().any(|b| !stays(*a, *b)))
    }

    /// Names, contacts, and contacts without room.
    pub(crate) fn sizes(&self) -> (usize, usize, u64) {
        let n = self.reached.values().map(BTreeMap::len).sum();
        (self.names.len(), n, self.lost)
    }
}

/// What an event tells these rules. Nothing if they are switched off.
pub(crate) fn hints(
    e: &Event,
    set: &crate::Settings,
    site: &crate::Site,
    follow: &Follow,
) -> Vec<Hint> {
    let mut out = vec![];
    let Some(f) = e.flow.filter(|_| wanted(e, set)) else {
        return out;
    };
    let (src, dst) = (f.src_ip.to_canonical(), f.dst_ip.to_canonical());
    let vlan = e.link.and_then(|l| l.vlan);
    if !(single(src) && within(&site.internal, src) && follow.home(src, vlan)) {
        return out;
    }
    match e.kind.as_str() {
        // Not mDNS, which Zeek writes to the same log.
        "dns" if f.dst_port == Some(DNS[0]) && !e.raw["rcode"].is_null() => {
            // Names on the way (CNAME) are in the same list.
            let all = e.raw["answers"].as_array().into_iter().flatten();
            let all = all.filter_map(|a| a.as_str()?.parse::<IpAddr>().ok());
            let all = all.map(|a| a.to_canonical()).filter(|a| single(*a));
            out.extend(all.map(Hint::Named));
            if !out.is_empty() {
                out.push(Hint::Answer);
            }
        }
        "ssl" | "http" if !e.domains.is_empty() => out.push(Hint::Named(dst)),
        "conn" if f.proto == proto::TCP => {
            let outside = single(dst) && !within(&site.internal, dst) && follow.other(dst, vlan);
            let resolver = f.dst_port.is_some_and(|p| DNS.contains(&p))
                || set.quiet.resolvers.iter().any(|r| r.to_canonical() == dst);
            if outside && !resolver && conn(e, true).is_some_and(|c| c.exchanged) {
                out.push(Hint::Reached(src, dst));
            }
        }
        _ => {}
    }
    out
}

fn wanted(e: &Event, set: &crate::Settings) -> bool {
    set.quiet.enabled && e.source == Source::Zeek && set.network_from.source() == Source::Zeek
}

/// The signs in this event: of the device that sent it, and of the pair.
pub(crate) fn signs(e: &Event, set: &crate::Settings) -> (&'static [usize], &'static [usize]) {
    let Some(f) = e.flow.filter(|f| wanted(e, set) && f.proto == proto::UDP) else {
        return (&[], &[]);
    };
    match (e.kind.as_str(), f.dst_port) {
        ("conn" | "dns", Some(MDNS | SSDP)) if f.dst_ip.to_canonical().is_multicast() => {
            (&[sign::ANNOUNCED], &[])
        }
        ("conn", Some(NTP)) if conn(e, false).is_some_and(|c| c.answered) => {
            (&[sign::TIME], &[sign::SERVER])
        }
        _ => (&[], &[]),
    }
}

/// What one device did on one day, in slots that can be judged.
#[derive(Clone, Debug, Default)]
struct Did {
    named: Bits,
    unnamed: Bits,
    /// Slots for each address without a name.
    to: BTreeMap<IpAddr, Bits>,
}

/// What is known of a device from the days before today.
#[derive(Clone, Debug, Default)]
pub(crate) struct Known {
    first: i64,
    last: i64,
    /// Days with connections to the outside.
    days: u32,
    /// The most slots with unexplained ones on a day, but for odd weeks.
    pub(crate) usual: u32,
    named: u32,
    unnamed: u32,
    to: BTreeMap<IpAddr, u32>,
    /// The last whole day on which there were not too many.
    normal: Option<i64>,
    pub(crate) judged: bool,
    pub(crate) never: bool,
}

/// The time servers of a device.
#[derive(Debug, Default)]
struct Servers {
    first: i64,
    days: u32,
    /// For each the first day, and the most slots on a day.
    all: BTreeMap<IpAddr, (i64, u32)>,
}

#[derive(Default)]
pub(crate) struct Learned {
    pub(crate) known: BTreeMap<IpAddr, Known>,
    servers: BTreeMap<IpAddr, Servers>,
    /// Of the last seven whole days: slots that can be judged for lookups.
    pub(crate) open: u32,
}

fn extra(s: &Store, d: i64) -> Option<&Extra> {
    let e = s.days.get(&d)?.day.extra.as_ref();
    e.filter(|e| !e.folded)
}

/// The days on whose lookups connections of day `d` can rest, if all are known.
fn names(s: &Store, d: i64) -> Option<Vec<&Extra>> {
    let from = d - i64::from(s.set.quiet.within_days);
    (from..=d).map(|d| extra(s, d)).collect()
}

/// In which slots of a day it can be told whether an address has a name: the sensor
/// has not been away for a day, and somebody's lookups are seen at about that time.
fn open(v: &View, d: i64) -> Bits {
    let mut out = [0; SLOT_WORDS];
    let Some(e) = extra(v.s, d).filter(|_| names(v.s, d).is_some()) else {
        return out;
    };
    let bad = [d - 1, d].map(|d| {
        let (known, blind) = (v.known(&v.net, d), v.blind(d));
        (known.into_iter().zip(blind)).map(|(k, b)| !k || b)
    });
    let answers = near(&e.answers);
    let (mut run, mut until) = (0, 0);
    for (i, bad) in bad.into_iter().flatten().enumerate() {
        run = if bad { run + 1 } else { 0 };
        if run >= DEAF {
            until = i + AFTER;
        }
        let Some(slot) = i.checked_sub(DAY_SLOTS as usize) else {
            continue;
        };
        if !bad && i >= until && has(&answers, slot) && first_of(d) + (slot as i64) < v.end {
            set_bit(&mut out, slot);
        }
    }
    out
}

fn did(s: &Store, d: i64, open: &Bits) -> BTreeMap<IpAddr, Did> {
    let mut out: BTreeMap<IpAddr, Did> = BTreeMap::new();
    let (Some(e), Some(names)) = (extra(s, d), names(s, d)) else {
        return out;
    };
    for (a, to) in &e.reached {
        for (b, slots) in to {
            let mut slots = *slots;
            slots.iter_mut().zip(open).for_each(|(s, o)| *s &= o);
            if count(&slots) == 0 {
                continue;
            }
            let x = out.entry(*a).or_default();
            let has_name = names.iter().any(|n| n.named(*b));
            let sum = if has_name {
                &mut x.named
            } else {
                &mut x.unnamed
            };
            sum.iter_mut().zip(slots).for_each(|(a, b)| *a |= b);
            if !has_name {
                x.to.insert(*b, slots);
            }
        }
    }
    out
}

fn too_many(set: &Settings, usual: u32) -> u32 {
    set.least_slots.max(set.factor * (usual + 1))
}

/// Whether a device ever got an answer from a DNS server, in all that is kept.
fn asks(s: &Store, a: IpAddr) -> bool {
    let k = Key::Host(a);
    let n = DAY_SLOTS as usize;
    let any = |d: &Day| {
        let r = d.records.get(&k);
        r.is_some_and(|r| (0..n).any(|i| r.seen_in(mark::LOOKUP, i)))
    };
    s.days.values().any(|s| any(&s.day))
}

/// Works out what is usual, from the days before `today`.
pub(crate) fn learn(v: &View, today: i64) -> Learned {
    let mut out = Learned::default();
    let (s, set) = (v.s, &v.s.set.quiet);
    if !set.enabled {
        return out;
    }
    let burn = i64::from(s.set.burn_in_days);
    if set.lookups {
        let mut weeks: BTreeMap<IpAddr, BTreeMap<i64, u32>> = BTreeMap::new();
        let mut counts: BTreeMap<IpAddr, Vec<(i64, u32)>> = BTreeMap::new();
        for d in today - i64::from(set.days)..today {
            let open = open(v, d);
            if d >= today - 7 {
                out.open += count(&open);
            }
            for (a, x) in did(s, d, &open) {
                let k = out.known.entry(a).or_insert_with(|| Known {
                    first: d,
                    ..Known::default()
                });
                let n = count(&x.unnamed);
                k.last = d;
                k.days += 1;
                k.named += count(&x.named);
                k.unnamed += n;
                for (b, slots) in &x.to {
                    *k.to.entry(*b).or_default() += count(slots);
                }
                counts.entry(a).or_default().push((d, n));
                // What may still have to be told is not usual yet.
                if d < today - STILL_NEWS - 1 {
                    let w = weeks.entry(a).or_default();
                    let w = w.entry((today - 1 - d) / 7).or_default();
                    *w = n.max(*w);
                }
            }
        }
        for (a, k) in &mut out.known {
            let weeks = weeks.remove(a).unwrap_or_default();
            k.usual = highest_usual(weeks.into_values().collect());
            k.judged = today - k.first >= burn && k.days >= ENOUGH_DAYS;
            let few = f64::from(k.named) <= set.never_share * f64::from(k.named + k.unnamed);
            k.never = k.judged
                && few
                && k.unnamed >= set.least_slots
                && k.last >= today - STILL_NEWS - 1
                && !asks(s, *a);
            let most = too_many(set, k.usual);
            let all = counts.get(a).into_iter().flatten();
            k.normal = all.filter(|x| x.1 < most).map(|x| x.0).next_back();
        }
    }
    if set.time {
        for (d, slot) in s.days.range(..today) {
            for (a, all) in servers(&slot.day) {
                let x = out.servers.entry(a).or_insert_with(|| Servers {
                    first: *d,
                    ..Servers::default()
                });
                x.days += 1;
                for (b, n) in all {
                    let one = x.all.entry(b).or_insert((*d, 0));
                    one.1 = one.1.max(n);
                }
            }
        }
    }
    out
}

/// The time servers that answered each device on a day, and in how many slots.
fn servers(d: &Day) -> BTreeMap<IpAddr, Vec<(IpAddr, u32)>> {
    let mut out: BTreeMap<IpAddr, Vec<(IpAddr, u32)>> = BTreeMap::new();
    if d.extra.is_none() {
        return out;
    }
    for (k, r) in &d.records {
        if let Key::Pair(a, b) = k
            && !r.signs.is_empty()
        {
            let n = r.signs.iter().map(|w| w.count_ones()).sum();
            out.entry(*a).or_default().push((*b, n));
        }
    }
    out
}

fn finding(what: What, a: IpAddr, since: i64, n: u32, least: u32) -> Silence {
    Silence {
        what,
        key: Key::Host(a),
        since,
        until: None,
        quiet: i64::from(n),
        least: i64::from(least),
        active: Some(true),
        nothing: false,
        with: vec![],
        left: 0,
        to: vec![],
    }
}

fn most_first(mut to: Vec<(IpAddr, u32)>) -> Vec<(IpAddr, u32)> {
    to.sort_by_key(|x| (std::cmp::Reverse(x.1), x.0));
    to
}

/// Connections without a lookup, and new time servers. `out` has the silences already.
pub(crate) fn look(
    v: &View,
    learned: &Learned,
    habits: &BTreeMap<Watched, (crate::habit::Habit, Judged)>,
    out: &mut Findings,
) {
    let set = &v.s.set.quiet;
    if !set.enabled {
        return;
    }
    let today = day_of_slot(v.end);
    let last = today - STILL_NEWS..=today;
    if set.lookups {
        for (a, k) in &learned.known {
            if k.never {
                let to = k.to.iter().map(|(b, n)| (*b, *n)).collect();
                out.silences.push(Silence {
                    nothing: true,
                    to: most_first(to),
                    ..finding(What::Unnamed, *a, k.first * DAY, k.unnamed, set.least_slots)
                });
            } else if let Some(d) = k.normal {
                out.seen
                    .insert((What::Unnamed, Key::Host(*a)), (d + 1) * DAY);
            }
        }
        for d in last.clone() {
            for (a, mut x) in did(v.s, d, &open(v, d)) {
                let Some(k) = learned.known.get(&a).filter(|k| k.judged && !k.never) else {
                    continue;
                };
                let least = too_many(set, k.usual);
                if count(&x.unnamed) < least {
                    continue;
                }
                let judged = habits.get(&Watched::Lookups(a));
                if judged.is_some_and(|h| h.1 == Judged::Yes) {
                    leave_to_lookups(v, a, d, &mut x, &out.silences);
                }
                let n = count(&x.unnamed);
                if n < least {
                    continue;
                }
                let to = x.to.iter().map(|(b, s)| (*b, count(s)));
                let to = most_first(to.filter(|x| x.1 > 0).collect());
                out.silences.push(Silence {
                    to,
                    ..finding(What::Unnamed, a, d * DAY, n, least)
                });
            }
        }
    }
    if set.time {
        for d in last {
            let Some(day) = v.s.days.get(&d) else {
                continue;
            };
            for (a, now) in servers(&day.day) {
                new_servers(v, learned, d, a, now, out);
            }
        }
    }
}

/// If a device gets no answers any more, `lookups_silent` tells it. What it does
/// meanwhile, or since it last got one, is the same story: only a later answer shows
/// that it still can look up.
fn leave_to_lookups(v: &View, a: IpAddr, d: i64, x: &mut Did, silences: &[Silence]) {
    let key = Key::Host(a);
    let mut last = None;
    for (day, s) in v.s.days.range(d..) {
        if let Some(r) = s.day.records.get(&key) {
            let at = (0..DAY_SLOTS as usize).rfind(|i| r.seen_in(mark::LOOKUP, *i));
            last = at.map(|i| first_of(*day) + i as i64).max(last);
        }
    }
    let told = |s: &&Silence| s.what == What::Lookups && s.key == key;
    let told: Vec<&Silence> = silences.iter().filter(told).collect();
    let mut keep = [0; SLOT_WORDS];
    for i in 0..DAY_SLOTS as usize {
        let slot = first_of(d) + i as i64;
        let t = slot * SLOT;
        let silent = |s: &&Silence| t >= s.since && s.until.is_none_or(|u| t < u);
        if last.is_some_and(|l| slot <= l) && !told.iter().any(silent) {
            set_bit(&mut keep, i);
        }
    }
    for b in x.to.values_mut().chain([&mut x.unnamed]) {
        b.iter_mut().zip(keep).for_each(|(b, k)| *b &= k);
    }
}

fn new_servers(
    v: &View,
    learned: &Learned,
    d: i64,
    a: IpAddr,
    now: Vec<(IpAddr, u32)>,
    out: &mut Findings,
) {
    let set = &v.s.set.quiet;
    let (Some(x), Some(names)) = (learned.servers.get(&a), names(v.s, d)) else {
        return;
    };
    // Without anybody's lookups it is not known whether one was looked up.
    let seen = names.last().is_some_and(|e| count(&e.answers) > 0);
    // The later one is news again.
    out.seen
        .insert((What::TimeServer, Key::Host(a)), (d + 1) * DAY);
    let burn = i64::from(v.s.set.burn_in_days);
    let settled = seen
        && d - x.first >= burn.max(i64::from(set.settled_days))
        && x.days >= ENOUGH_DAYS
        && !x.all.values().any(|(first, n)| {
            *first > x.first
                && (d - i64::from(set.settled_days)..d).contains(first)
                && *n >= set.server_slots
        });
    if !settled {
        return;
    }
    let new = |(b, n): &(IpAddr, u32)| {
        *n >= set.server_slots
            && x.all.get(b).is_none_or(|o| o.0 >= d)
            // Behind a name such as that of a pool there are new ones all the time.
            && !names.iter().any(|e| e.named(*b))
    };
    let to = most_first(now.into_iter().filter(new).collect());
    if let Some(first) = to.first() {
        out.silences.push(Silence {
            quiet: i64::from(first.1),
            to,
            ..finding(What::TimeServer, a, d * DAY, 0, set.server_slots)
        });
    }
}

/// What a device reached outside, for [`shares`].
#[derive(Clone, Debug, PartialEq)]
pub struct Share {
    pub device: IpAddr,
    /// Slots of five minutes with connections to addresses that have a name, and
    /// with some to addresses without. One slot can be both.
    pub named: u32,
    pub unnamed: u32,
    /// Different addresses, summed over the days.
    pub addresses: usize,
    /// Those without a name, with their slots, the most first.
    pub to: Vec<(IpAddr, u32)>,
    /// Whether it was itself seen to get an answer from a DNS server.
    pub asks: bool,
}

/// How much of what each device reached is explained by lookups, for a day (days since
/// 1970) or for all. Without regard to learning, or to whether enough was seen before:
/// for trying the rule on logs. Reads only.
pub fn shares(s: &Store, day: Option<i64>) -> Vec<Share> {
    let mut out: BTreeMap<IpAddr, (Share, BTreeMap<IpAddr, u32>)> = BTreeMap::new();
    let within = i64::from(s.set.quiet.within_days);
    for d in s.days.keys().filter(|d| day.is_none_or(|x| x == **d)) {
        let Some(e) = extra(s, *d) else { continue };
        let names: Vec<&Extra> = (d - within..=*d).filter_map(|d| extra(s, d)).collect();
        for (a, all) in &e.reached {
            let (mut yes, mut no) = ([0; SLOT_WORDS], [0; SLOT_WORDS]);
            let new = || {
                let share = Share {
                    device: *a,
                    named: 0,
                    unnamed: 0,
                    addresses: 0,
                    to: vec![],
                    asks: asks(s, *a),
                };
                (share, BTreeMap::new())
            };
            let (share, to) = out.entry(*a).or_insert_with(new);
            for (b, slots) in all {
                let named = names.iter().any(|n| n.named(*b));
                let sum = if named { &mut yes } else { &mut no };
                sum.iter_mut().zip(slots).for_each(|(a, b)| *a |= b);
                if !named {
                    *to.entry(*b).or_default() += count(slots);
                }
            }
            share.addresses += all.len();
            share.named += count(&yes);
            share.unnamed += count(&no);
        }
    }
    let done = |(mut s, to): (Share, BTreeMap<IpAddr, u32>)| {
        s.to = most_first(to.into_iter().collect());
        s
    };
    out.into_values().map(done).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(n: u32) -> IpAddr {
        std::net::Ipv4Addr::from(0xc612_0000 + n).into()
    }

    #[test]
    fn names_without_room_are_never_taken_for_missing() {
        let set = Settings {
            names: 100,
            ..Settings::default()
        };
        let mut e = Extra::default();
        (0..5000).for_each(|n| e.take(&Hint::Named(ip(n)), 0, &set));
        assert_eq!(e.names.len(), 100);
        assert!((0..5000).all(|n| e.named(ip(n))));
        // And hardly any other seems to have one.
        let wrong = (5000..25_000).filter(|n| e.named(ip(*n))).count();
        assert!(wrong < 400, "{wrong}");
        assert!(e.sound());
        let again: Extra = serde_json::from_slice(&serde_json::to_vec(&e).unwrap()).unwrap();
        assert_eq!(again, e);
    }

    #[test]
    fn whoever_has_many_contacts_makes_way() {
        let mut e = Extra::default();
        let host = |n: u8| IpAddr::from([10, 0, 0, n]);
        for h in 1..=8 {
            (0..100).for_each(|n| e.reach(host(h), ip(n), 0, 100));
        }
        e.reach(host(9), ip(7), 5, 100);
        e.reach(host(9), ip(8), 5, 100);
        assert_eq!(e.reached[&host(9)].len(), 2);
        assert_eq!(e.sizes().1, 100);
        assert!(e.sizes().2 > 0);
        assert!(e.reached.values().all(|m| m.len() <= 25));
    }

    #[test]
    fn an_hour_around() {
        let mut b = [0; SLOT_WORDS];
        set_bit(&mut b, 3);
        set_bit(&mut b, 287);
        let n = near(&b);
        let all: Vec<usize> = (0..320).filter(|i| has(&n, *i)).collect();
        let want: Vec<usize> = (0..=15).chain(275..288).collect();
        assert_eq!(all, want);
    }
}
