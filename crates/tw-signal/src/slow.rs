//! Who sends more to the outside than before, day after day (S3).
//!
//! Three looks at whole days, each for what the others do not see:
//!
//! - **one address**: a device sends something to the same address on most days,
//!   and did not before, or less than half as much. This does not depend on how
//!   much else the device sends.
//! - **the hours**: there is something in hours that used to be empty, whatever
//!   the address.
//! - **the days**: day after day there is more than on three of four days before,
//!   whenever and wherever to.
//!
//! **Evidence.** Only connections over TCP in which both sides sent data. A lone
//! forged packet can neither add to what is usual nor make a day look quiet. What
//! goes over UDP is counted, too, but looked at by itself, because there a packet
//! can fake the answer. Whoever can send both sides of a connection past the sensor
//! can fake that over TCP, too: add an upload, or make one look usual.
//!
//! **Unknown is not quiet.** A day of which a part is unknown counts if there was
//! more all the same, and otherwise not at all. A day on which the device was not
//! there says nothing.

use crate::DAY;
use crate::growth::{Counted, Rise, most, own_shift, rise, shift};
use crate::key::{Feature, Key, Kind};
use crate::store::Store;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

/// Days that are looked at together. What was usual is taken from those before.
pub(crate) const WINDOW: i64 = 14;
/// The same for the hours.
const HOURS_WINDOW: i64 = 10;
/// Days of them on which the device has to be there.
const SOME_DAYS: usize = 5;
/// An address that was used before has to get so many times as much.
const GROWN: f64 = 2.0;
/// What was told is told again when it has grown so many times.
const AGAIN: f64 = 4.0;
/// The hours have to differ by so much more than they did among themselves.
const OWN: f64 = 1.5;
const MB: f64 = 1e6;

/// The settings, `[slow]` in the engine's configuration. It works with the series,
/// and only if these are switched on.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Settings {
    pub enabled: bool,
    /// Megabytes a day above the usual that are worth a word.
    pub least_mb: f64,
    /// To one address on so many days, of the last 14 ...
    pub address_days: u32,
    /// ... or altogether on so many.
    pub days: u32,
    /// The part of the hours that has to have moved up.
    pub hours_share: f64,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            enabled: true,
            least_mb: 1.0,
            address_days: 6,
            days: 8,
            hours_share: 0.2,
        }
    }
}

impl Settings {
    pub fn check(&self) -> Result<(), String> {
        for (name, n, lo, hi) in [
            ("least_mb", self.least_mb, 0.01, 1e6),
            ("address_days", self.address_days.into(), 4.0, WINDOW as f64),
            ("days", self.days.into(), 4.0, WINDOW as f64),
            ("hours_share", self.hours_share, 0.05, 1.0),
        ] {
            if !(lo..=hi).contains(&n) {
                return Err(format!("{name} must be {lo} to {hi}"));
            }
        }
        Ok(())
    }

    fn least(&self) -> f64 {
        self.least_mb * MB
    }
}

/// By which look something was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Look {
    Address(IpAddr),
    Hours,
    Days,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Found {
    pub look: Look,
    /// The day on which it began, as far as can be told.
    pub since: i64,
    /// Megabytes a day before and now; for the hours, the percentage of them that
    /// has moved up, and how many are allowed.
    pub usual: f64,
    pub now: f64,
    /// The amounts, for the hours as well. `None` if too little is known of before.
    pub sent: Option<Sent>,
    /// It was reported with this amount and has grown since.
    pub before: Option<f64>,
}

/// Megabytes a day.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct Sent {
    /// What was usual before.
    pub usual: f64,
    /// What a report says.
    pub told: f64,
    /// So much was reached on as many days as it takes to be found. One odd day
    /// does not change it.
    #[serde(skip)]
    pub level: f64,
}

impl Sent {
    /// Of `days`, those in the window.
    fn new(usual: f64, told: f64, days: &[(i64, Counted)], enough: u32) -> Sent {
        let mut all: Vec<f64> = days.iter().map(|x| x.1.n / MB).collect();
        all.sort_unstable_by(|a, b| b.total_cmp(a));
        let level = all.get(enough as usize - 1).copied().unwrap_or(0.0);
        Sent {
            usual: usual / MB,
            told: level.max(told / MB),
            level,
        }
    }

    /// Whether `now` is much more than what was told: so many times as much above
    /// what was usual when it was first told.
    pub fn outgrown(&self, now: &Sent, least_mb: f64) -> bool {
        let more = (self.told - self.usual).max(least_mb);
        now.level > self.usual + AGAIN * more
    }
}

/// A device that sends more.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Upload {
    pub host: IpAddr,
    /// Over UDP and not TCP.
    pub loosely: bool,
    pub found: Vec<Found>,
}

/// A device and an address outside.
pub(crate) type Pairs = BTreeSet<(IpAddr, IpAddr)>;

/// What was worked out from the whole days before `today`.
#[derive(Clone, Debug, Default)]
pub(crate) struct Uploads {
    pub found: Vec<Upload>,
    /// Devices of which enough is known, and others.
    pub judged: BTreeSet<IpAddr>,
    pub learning: BTreeSet<IpAddr>,
}

/// One day of a device or a pair, hour by hour.
#[derive(Clone, Copy)]
struct Hours([Option<f64>; 24]);

impl Hours {
    fn sum(&self) -> Counted {
        Counted {
            n: self.0.iter().flatten().sum(),
            whole: self.0.iter().all(Option::is_some),
        }
    }

    fn known(&self) -> Vec<f64> {
        self.0.iter().flatten().copied().collect()
    }
}

fn by_day(s: &Store, k: &Key, f: Feature) -> BTreeMap<i64, Hours> {
    let mut out = BTreeMap::new();
    for (t, n) in s.hours(k, f).iter().flat_map(|x| x.iter()) {
        let d = out.entry(t.div_euclid(DAY)).or_insert(Hours([None; 24]));
        d.0[(t.rem_euclid(DAY) / crate::HOUR) as usize] = n.map(|n| n as f64);
    }
    out
}

/// The days of a device on which it exchanged something, and that are over. Not the
/// first of them: when on that day it came is only known from evidence that a lone
/// packet can fake.
fn present(s: &Store, k: &Key, f: Feature, today: i64) -> BTreeMap<i64, Hours> {
    let there = by_day(s, k, Feature::Exchanges);
    let there = there.iter().filter(|(_, h)| h.sum().n > 0.0);
    let there: BTreeSet<i64> = there.map(|x| *x.0).skip(1).collect();
    let mut days = by_day(s, k, f);
    days.retain(|d, _| *d < today && there.contains(d));
    days
}

/// Pairs that sent more than the least on enough days to be looked at. There can
/// be a hundred thousand others.
fn candidates(s: &Store, set: &Settings, today: i64, f: Feature) -> BTreeMap<IpAddr, Vec<IpAddr>> {
    let at = Kind::Pair.features().iter().position(|x| *x == f);
    let mut days: BTreeMap<&Key, u32> = BTreeMap::new();
    for (_, slot) in s.days.range(today - WINDOW..today) {
        for (k, r) in &slot.day.records {
            if let (Key::Pair(..), Some(i)) = (k, at) {
                let n: u64 = r.hours(Kind::Pair).map(|h| h.1[i]).sum();
                if n as f64 > set.least() {
                    *days.entry(k).or_default() += 1;
                }
            }
        }
    }
    let mut out: BTreeMap<IpAddr, Vec<IpAddr>> = BTreeMap::new();
    for (k, n) in days {
        if let (Key::Pair(a, b), true) = (k, n >= set.address_days) {
            out.entry(*a).or_default().push(*b);
        }
    }
    out
}

/// `told` are pairs that have been reported, over TCP and over UDP: what goes to
/// them is no news about the device.
pub(crate) fn uploads(s: &Store, set: &Settings, today: i64, told: &[Pairs; 2]) -> Uploads {
    let mut out = Uploads::default();
    let hosts: Vec<IpAddr> = (s.keys().into_iter())
        .filter_map(|k| match k {
            Key::Host(a) => Some(a),
            _ => None,
        })
        .collect();
    for (f, told) in [Feature::Uploaded, Feature::UploadedLoosely]
        .into_iter()
        .zip(told)
    {
        let loosely = f == Feature::UploadedLoosely;
        let pairs = candidates(s, set, today, f);
        for a in &hosts {
            let k = Key::Host(*a);
            let days = present(s, &k, f, today);
            let v = Device {
                s,
                set,
                today,
                f,
                days: &days,
            };
            let mine = pairs.get(a).into_iter().flatten();
            let mut all: Vec<Found> = mine.filter_map(|b| v.address(*a, *b)).collect();
            // The rest of what it sends.
            let mut rest = days.clone();
            let known = told.iter().filter(|t| t.0 == *a).map(|t| t.1);
            let new = all.iter().filter_map(|f| match f.look {
                Look::Address(b) => Some(b),
                _ => None,
            });
            for b in known.chain(new).collect::<BTreeSet<_>>() {
                for (d, h) in by_day(s, &Key::Pair(*a, b), f) {
                    let Some(r) = rest.get_mut(&d) else { continue };
                    for (x, y) in r.0.iter_mut().zip(h.0) {
                        *x = x.map(|x| (x - y.unwrap_or(0.0)).max(0.0));
                    }
                }
            }
            let v = Device { days: &rest, ..v };
            let judged = v.whole(&mut all);
            if !loosely {
                let list = if judged {
                    &mut out.judged
                } else {
                    &mut out.learning
                };
                list.insert(*a);
            }
            if !all.is_empty() {
                out.found.push(Upload {
                    host: *a,
                    loosely,
                    found: all,
                });
            }
        }
    }
    out
}

/// What is known of one device.
struct Device<'a> {
    s: &'a Store,
    set: &'a Settings,
    today: i64,
    f: Feature,
    /// Those on which it was there.
    days: &'a BTreeMap<i64, Hours>,
}

impl Device<'_> {
    /// The days before the window, and those in it.
    fn split<T>(&self, all: &[(i64, T)], window: i64) -> usize {
        all.partition_point(|x| x.0 < self.today - window)
    }

    /// How far the days in the window climb, and the place of the first of them.
    /// `known` days before it have to be known.
    fn climb(&self, all: &[(i64, Counted)], known: usize, times: f64) -> Option<(usize, Rise)> {
        let i = self.split(all, WINDOW);
        let only = |v: &[(i64, Counted)]| v.iter().map(|x| x.1).collect::<Vec<_>>();
        let (before, now) = (only(&all[..i]), only(&all[i..]));
        Some((i, rise(&before, &now, known, self.set.least(), times)?))
    }

    fn burn_in(&self) -> usize {
        self.s.set.burn_in_days as usize
    }

    /// The days of a pair. Where it does not appear it sent nothing, if it would
    /// have had a place.
    fn pair(&self, a: IpAddr, b: IpAddr) -> Vec<(i64, Counted)> {
        let k = Key::Pair(a, b);
        let at = Kind::Pair.features().iter().position(|x| *x == self.f);
        let kept = self.today - i64::from(self.s.set.pair_days);
        let proved = self.f == Feature::Uploaded;
        let one = |(d, h): (&i64, &Hours)| {
            let slot = self.s.days.get(d)?;
            let (n, sure) = match slot.day.records.get(&k) {
                // If it had no place for a part of the day, there was at least this.
                Some(r) => {
                    let all = r.hours(Kind::Pair).filter_map(|h| Some(h.1[at?]));
                    (all.sum::<u64>() as f64, !r.partly)
                }
                None => (0.0, !self.s.turned_away(&k, *d, slot, proved)),
            };
            let whole = sure && h.sum().whole;
            Some((*d, Counted { n, whole }))
        };
        self.days.range(kept + 1..).filter_map(one).collect()
    }

    /// How far an address climbs that this device sends to, and the first day.
    /// Pairs are not kept for long, and not everybody is there each day. So half of
    /// the days have to be known, if the device itself is known for all of them.
    fn to(&self, a: IpAddr, b: IpAddr) -> Option<(Rise, i64, Sent)> {
        let first = *self.days.keys().next()?;
        if first > self.today - WINDOW - self.burn_in() as i64 {
            return None;
        }
        let all = self.pair(a, b);
        let (i, r) = self.climb(&all, self.burn_in().div_ceil(2), GROWN)?;
        let sent = Sent::new(r.usual, r.now, &all[i..], self.set.address_days);
        Some((r, all.get(i + r.since)?.0, sent))
    }

    /// Whether an address took the place of another one: services move. The other
    /// got about as much on almost all of the last days, and gets nothing since.
    fn took_over(&self, a: IpAddr, b: IpAddr, now: f64, since: i64) -> bool {
        let last: Vec<i64> = (self.days.range(..since).rev())
            .map(|d| *d.0)
            .take(SOME_DAYS)
            .collect();
        let slots = last.iter().filter_map(|d| self.s.days.get(d));
        let all: BTreeSet<IpAddr> = slots
            .flat_map(|s| s.day.records.keys())
            .filter_map(|k| match k {
                Key::Pair(x, y) if *x == a && *y != b => Some(*y),
                _ => None,
            })
            .collect();
        all.into_iter().any(|o| {
            let sent = |x: &&(i64, Counted)| x.1.n > self.set.least();
            let days = self.pair(a, o);
            let before = days.iter().filter(|x| last.contains(&x.0)).filter(sent);
            let before: Vec<f64> = before.map(|x| x.1.n).collect();
            let mean = before.iter().sum::<f64>() / before.len().max(1) as f64;
            // On the day of the change both were used.
            let after = days.iter().filter(|x| x.0 > since).filter(sent).count();
            before.len() + 1 >= SOME_DAYS && after == 0 && now <= mean * GROWN
        })
    }

    fn address(&self, a: IpAddr, b: IpAddr) -> Option<Found> {
        let (r, since, sent) = self.to(a, b)?;
        let enough = r.sum >= most(self.set.address_days);
        (enough && !self.took_over(a, b, r.now, since)).then(|| Found {
            look: Look::Address(b),
            since,
            usual: r.usual / MB,
            now: r.now / MB,
            sent: Some(sent),
            before: None,
        })
    }

    /// The part of the hours that has moved up, how much is needed, and since when.
    /// `None` if too little is known of before.
    fn moved(&self) -> Option<(f64, f64, i64)> {
        let all: Vec<(i64, &Hours)> = self.days.iter().map(|(d, h)| (*d, h)).collect();
        let i = self.split(&all, HOURS_WINDOW);
        let whole = all[..i].iter().filter(|x| x.1.sum().whole);
        let before: Vec<Vec<f64>> = whole.map(|x| x.1.known()).collect();
        if before.len() < self.burn_in() {
            return None;
        }
        let now: Vec<f64> = all[i..].iter().flat_map(|x| x.1.known()).collect();
        let least = self.set.least() / 24.0;
        let limit = (own_shift(&before, least) * OWN).max(self.set.hours_share);
        // One odd day is not enough.
        if now.len() < SOME_DAYS * 24 {
            return Some((0.0, limit, self.today));
        }
        Some((shift(&before.concat(), &now, least), limit, all[i].0))
    }

    /// Looks at all it sends. Returns whether enough is known.
    fn whole(&self, out: &mut Vec<Found>) -> bool {
        let sums = self.days.iter().map(|(d, h)| (*d, h.sum()));
        let sums: Vec<_> = sums.collect();
        let climb = self.climb(&sums, self.burn_in(), 1.0);
        if let Some((i, r)) = climb
            && r.sum >= most(self.set.days)
        {
            out.push(Found {
                look: Look::Days,
                since: sums[i + r.since].0,
                usual: r.usual / MB,
                now: r.now / MB,
                sent: Some(Sent::new(r.usual, r.now, &sums[i..], self.set.days)),
                before: None,
            });
        }
        let Some((moved, limit, since)) = self.moved() else {
            return false;
        };
        if moved >= limit {
            // When it began is not known well enough for an average.
            let most = |v: &[(i64, Counted)]| v.iter().map(|x| x.1.n).fold(0.0, f64::max);
            let sent = climb.map(|(i, r)| {
                let told = most(&sums[self.split(&sums, HOURS_WINDOW)..]);
                Sent::new(r.usual, told, &sums[i..], self.set.days)
            });
            out.push(Found {
                look: Look::Hours,
                since,
                usual: limit * 100.0,
                now: moved * 100.0,
                sent,
                before: None,
            });
        }
        true
    }
}

/// How far each look gets by itself for each device before day `today`: the days in a
/// row that one address and all together are worth, and the hours as a part of what is
/// needed. Only for measuring.
#[doc(hidden)]
pub fn scores(s: &Store, set: &Settings, today: i64) -> BTreeMap<IpAddr, [f64; 3]> {
    let mut out = BTreeMap::new();
    // To see how close others come, too.
    let set = Settings {
        address_days: 1,
        ..set.clone()
    };
    let f = Feature::Uploaded;
    let pairs = candidates(s, &set, today, f);
    for k in s.keys() {
        let Key::Host(a) = k else { continue };
        let days = &present(s, &k, f, today);
        let v = Device {
            s,
            set: &set,
            today,
            f,
            days,
        };
        let one = pairs.get(&a).into_iter().flatten().filter_map(|b| {
            let (r, since, _) = v.to(a, *b)?;
            (r.sum > 0.0 && !v.took_over(a, *b, r.now, since)).then_some(r.sum)
        });
        let one = one.fold(0.0, f64::max);
        let sums: Vec<(i64, Counted)> = days.iter().map(|(d, h)| (*d, h.sum())).collect();
        let by_days = v.climb(&sums, v.burn_in(), 1.0).map_or(0.0, |r| r.1.sum);
        let hours = v.moved().map_or(0.0, |(m, limit, _)| m / limit);
        out.insert(a, [one / most(1), hours, by_days / most(1)]);
    }
    out
}
