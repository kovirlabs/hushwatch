//! Generated homes as counts by hour, for months: for the tests and the example
//! `habits`. How much a device of a kind does, and how that wanders from week to week,
//! are assumptions and not measured.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::net::IpAddr;
use tw_rules::Detection;
use tw_signal::{Counts, Feature, Habits, Key, Memory, Series};
use tw_testgen::message::Rng;

pub const HOUR: i64 = 3_600_000_000;
pub const DAY: i64 = 24 * HOUR;
/// 2026-10-05T00:00:00Z, a Monday.
pub const START: i64 = 1_791_158_400_000_000;

pub const KINDS: [&str; 6] = ["laptop", "phone", "television", "camera", "server", "plug"];
pub const FEATURES: [Feature; 5] = [
    Feature::Exchanges,
    Feature::Uploaded,
    Feature::Connections,
    Feature::Destinations,
    Feature::Queries,
];

pub struct Dice(pub Rng);

impl Dice {
    pub fn new(seed: u64) -> Dice {
        Dice(Rng::new(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) + 1))
    }

    pub fn part(&mut self) -> f64 {
        self.0.range(1, 1_000_000) as f64 / 1e6
    }

    pub fn often(&mut self, p: f64) -> bool {
        self.part() < p
    }

    pub fn normal(&mut self) -> f64 {
        let (a, b) = (self.part(), self.part());
        (-2.0 * a.ln()).sqrt() * (std::f64::consts::TAU * b).cos()
    }

    /// As many as chance makes of `mean`.
    pub fn count(&mut self, mean: f64) -> u64 {
        if mean > 30.0 {
            return (mean + self.normal() * mean.sqrt()).round().max(0.0) as u64;
        }
        let (mut n, mut p, least) = (0, self.part(), (-mean).exp());
        while p > least {
            n += 1;
            p *= self.part();
        }
        n
    }
}

/// Counts of an hour, in the order of [`FEATURES`].
pub type Hour = Option<[u64; 5]>;

/// How a home lives.
#[derive(Clone, Copy, Debug)]
pub struct Ways {
    /// How far the weeks of people and of machines are apart, as a logarithm. One
    /// week is partly like the one before.
    pub people: f64,
    pub machines: f64,
    /// The family is away for 3 to 9 days now and then, and devices have odd days.
    pub events: bool,
}

/// Decided before anything was measured.
pub const ORDINARY: Ways = Ways {
    people: 0.15,
    machines: 0.05,
    events: true,
};

#[derive(Clone, Default)]
pub struct Home {
    pub hosts: BTreeMap<Key, Vec<Hour>>,
    /// Failed sign-ins by hour.
    pub accounts: BTreeMap<Key, Vec<Option<u64>>>,
    /// Sign-ins that worked.
    pub logins: BTreeMap<Key, Vec<Option<u64>>>,
    /// The series of all days before this one are lost.
    pub lost: usize,
    /// What is told of it ends here, in hours.
    pub end: usize,
}

pub fn host(i: u8) -> Key {
    Key::Host(IpAddr::from([10, 0, 0, i]))
}

impl Home {
    fn first_day(&self) -> usize {
        (self.end / 24).saturating_sub(89).max(self.lost)
    }

    fn series(&self, k: &Key, f: Feature, all: bool) -> Option<Series> {
        let values: Vec<Option<u64>> = if let Some(a) = self.accounts.get(k) {
            let mut values = a.clone();
            // Events are all of them, whether or not they failed.
            if let (Feature::Events, Some(l)) = (f, self.logins.get(k)) {
                for (n, more) in values.iter_mut().zip(l) {
                    *n = n.zip(*more).map(|(n, m)| n + m);
                }
            }
            values
        } else {
            let i = FEATURES.iter().position(|x| *x == f)?;
            let hours = self.hosts.get(k)?.iter();
            hours.map(|h| h.map(|n| n[i])).collect()
        };
        // As in the store, nothing is said of the time before it was first there.
        let first = values.iter().position(|n| n.is_some_and(|n| n > 0));
        let first = if all { 0 } else { first? };
        let end = self.end.min(values.len());
        // Series are kept for 90 days.
        let first = first.max(self.first_day() * 24);
        (first < end).then(|| Series {
            start: START + first as i64 * HOUR,
            step: HOUR,
            values: values[first..end].to_vec(),
        })
    }
}

impl Counts for Home {
    fn keys(&self) -> Vec<Key> {
        self.hosts
            .keys()
            .chain(self.accounts.keys())
            .cloned()
            .collect()
    }

    fn hours(&self, k: &Key, f: Feature) -> Option<Series> {
        self.series(k, f, false)
    }

    fn all_hours(&self, k: &Key, f: Feature) -> Option<Series> {
        self.series(k, f, true)
    }

    fn span(&self) -> Option<(i64, i64)> {
        let first = self.first_day() as i64 * DAY;
        Some((START + first, START + self.end as i64 * HOUR))
    }
}

/// The days on which nobody is at home.
fn away(seed: u64, days: usize) -> Vec<bool> {
    let mut r = Dice::new(seed ^ 0xa3);
    let mut out = vec![false; days];
    let mut d = 0;
    while d < days {
        if r.often(1.0 / 60.0) {
            let n = r.0.range(3, 9) as usize;
            out.iter_mut().skip(d).take(n).for_each(|x| *x = true);
            d += n + 14;
        }
        d += 1;
    }
    out
}

/// One device, hour by hour.
pub fn device(kind: &str, seed: u64, days: usize, ways: Ways, away: &[bool]) -> Vec<Hour> {
    let mut r = Dice::new(seed);
    let person = matches!(kind, "laptop" | "phone" | "television");
    let (weeks, by_day) = if person {
        (ways.people, 0.25)
    } else {
        (ways.machines, 0.05)
    };
    let (mut week, mut out) = (r.normal() * weeks, vec![]);
    for d in 0..days {
        if d % 7 == 0 {
            week = 0.6 * week + 0.8 * weeks * r.normal();
        }
        let weekend = d % 7 >= 5;
        let gone = ways.events && away.get(d).copied().unwrap_or(false);
        let busy = (week + by_day * r.normal()).exp();
        let off = kind == "laptop" && r.often(if weekend { 0.4 } else { 0.1 });
        let odd = ways.events && r.often(0.02);
        let odd_hour = r.0.range(8, 22) as usize;
        for h in 0..24 {
            // Connections, the part of them that is TCP and answered, and megabytes.
            let (mut n, tcp, mut mb): (f64, f64, f64) = match kind {
                "laptop" if (8..23).contains(&h) && r.often(0.5) => (120.0, 0.6, 3.0),
                "laptop" => (0.0, 0.6, 0.0),
                "phone" if (7..23).contains(&h) && r.often(0.6) => (90.0, 0.5, 2.0),
                "phone" => (12.0, 0.5, 0.05),
                "television" if (17..23).contains(&h) && !gone && r.often(0.6) => {
                    (150.0, 0.7, 10.0)
                }
                "television" => (20.0, 0.7, 0.05),
                "camera" => (30.0, 0.9, 80.0),
                "server" if h == 2 => (300.0, 0.8, 3000.0),
                "server" => (60.0, 0.8, 5.0),
                _ => (6.0, 0.9, 0.05),
            };
            if (off || gone) && matches!(kind, "laptop" | "phone") {
                out.push(Some([0; 5]));
                continue;
            }
            if odd && (odd_hour..odd_hour + 2).contains(&h) {
                (n, mb) = (n * 4.0 + 50.0, mb * 4.0);
            }
            let all = r.count(n * busy);
            let whole = r.count(all as f64 * tcp).min(all);
            let spread = if person { 1.0 } else { 0.2 };
            let up = if whole == 0 {
                0.0
            } else {
                mb * 1e6 * busy * (spread * r.normal()).exp()
            };
            let to = if person {
                r.count(1.5 * (all as f64).powf(0.7)).min(all)
            } else {
                r.count(3.0).min(all)
            };
            let asked = r.count(all as f64 * 0.8);
            out.push(Some([whole, up as u64, all, to.min(266), asked]));
        }
    }
    out
}

/// A home with a device of each kind, at 10.0.0.10 and the next.
pub fn home(seed: u64, days: usize, ways: Ways) -> Home {
    let away = away(seed, days);
    let all = KINDS.iter().enumerate();
    let hosts = all.map(|(i, k)| {
        let seed = seed * 1000 + i as u64;
        (host(10 + i as u8), device(k, seed, days, ways, &away))
    });
    Home {
        hosts: hosts.collect(),
        end: days * 24,
        ..Home::default()
    }
}

/// From day `from` on it grows by so much a week.
pub fn grows(all: &mut [Hour], from: usize, a_week: f64, r: &mut Dice) {
    for (i, h) in all.iter_mut().enumerate().skip(from * 24) {
        let more = a_week.powf((i / 24 - from) as f64 / 7.0);
        for n in h.iter_mut().flatten() {
            let x = *n as f64 * more;
            *n = x as u64 + u64::from(r.often(x.fract()));
        }
    }
}

/// From day `from` on what was done in the 12 hours from 8 on is done in those from 20
/// on. The days have as much as before.
pub fn moves_to_the_night(all: &mut [Hour], from: usize) {
    for d in all.chunks_exact_mut(24).skip(from) {
        d.rotate_left(12);
    }
}

pub fn unknown(home: &mut Home, days: std::ops::Range<usize>) {
    for v in home.hosts.values_mut() {
        v[days.start * 24..days.end * 24].fill(None);
    }
    for v in home.accounts.values_mut() {
        v[days.start * 24..days.end * 24].fill(None);
    }
}

/// Everything that is told, with the day on which it was. Day by day, and stored at
/// once.
pub fn play(m: &Memory, home: &mut Home, days: std::ops::Range<usize>) -> Vec<(usize, Detection)> {
    let mut out = vec![];
    let many = days.len() > 1;
    for d in days {
        // Two hours into the day.
        home.end = d * 24 + 2;
        while m.look_at(home, START + home.end as i64 * HOUR) {}
        // A disk takes its time over each file, and most days have nothing to tell.
        if m.status()["reports_waiting"] == 0 {
            continue;
        }
        let h = m.reports();
        m.stored(&h);
        out.extend(h.reports.into_iter().map(|r| (d, r)));
    }
    if many {
        m.save();
    }
    out
}

pub fn memory(dir: &std::path::Path, set: &Habits, zone: &str) -> Memory {
    let series = tw_signal::Settings {
        enabled: true,
        time_zone: zone.into(),
        ..tw_signal::Settings::default()
    };
    let now = std::time::Instant::now();
    let book = tw_signal::Book::open(dir, series, tw_signal::Site::default(), now).unwrap();
    Memory::open(dir, set.clone(), &book).unwrap()
}
