//! A locked reference and what is compared with it: the numbers alone, without
//! devices or files.
//!
//! Everything that is kept is a whole number, so that a reference read back from a
//! file is the same to the last bit, and gives the same answer.

use crate::HOUR;
use crate::store::Series;
use jiff::Timestamp;
use jiff::tz::TimeZone;
use serde::{Deserialize, Serialize};

/// The hours of a working day and of one at the weekend; and, once there are days
/// enough, each hour of the week.
const COARSE: usize = 48;
const FINE: usize = 168;
/// An hour is judged if the reference has so many of its kind.
const SAMPLES: u32 = 4;

/// The dates and hours on the wall of a stretch of time.
pub(crate) struct Clock {
    start: i64,
    at: Vec<(i64, u8)>,
}

impl Clock {
    pub fn new(from: i64, to: i64, zone: &TimeZone) -> Clock {
        // Whole days at both ends, wherever the zone is.
        let start = (from.div_euclid(HOUR) - 48) * HOUR;
        let hours = (to - start).div_euclid(HOUR) + 48;
        let at = |i| {
            let t = Timestamp::from_microsecond(start + i * HOUR).unwrap_or_default();
            local(t, zone)
        };
        Clock {
            start,
            at: (0..hours).map(at).collect(),
        }
    }

    /// The days of a series, in order. `None` for one with counts of something else
    /// than hours, or outside of this stretch.
    pub fn days(&self, s: &Series) -> Option<Vec<Day>> {
        let first = usize::try_from((s.start - self.start).div_euclid(HOUR)).ok()?;
        if s.step != HOUR || first + s.values.len() + 26 > self.at.len() || first < 26 {
            return None;
        }
        let mut out: Vec<Day> = vec![];
        for (i, n) in s.values.iter().enumerate() {
            let (date, hour) = self.at[first + i];
            if out.last().is_none_or(|d| d.date != date) {
                out.push(Day {
                    date,
                    hours: vec![],
                    whole: false,
                });
            }
            if let Some(d) = out.last_mut() {
                d.hours.push((hour, *n));
            }
        }
        // Only the first and the last can lack hours that are not even there.
        let len = out.len();
        for (i, d) in out.iter_mut().enumerate() {
            let near = |x: &&(i64, u8)| x.0 == d.date;
            let there = d.hours.len();
            let all = if i == 0 {
                there + self.at[..first].iter().rev().take_while(near).count()
            } else {
                there
            };
            let end = first + s.values.len();
            let all = if i + 1 == len {
                all + self.at[end..].iter().take_while(near).count()
            } else {
                all
            };
            d.whole = there == all && d.hours.iter().all(|h| h.1.is_some());
        }
        Some(out)
    }
}

fn local(t: Timestamp, zone: &TimeZone) -> (i64, u8) {
    let t = zone.to_datetime(t);
    let epoch = jiff::civil::date(1970, 1, 1);
    let days = epoch.until(t.date()).map_or(0, |s| s.get_days());
    (i64::from(days), t.hour() as u8)
}

/// The date by the clocks of a zone, in days since 1970.
pub(crate) fn date_of(micros: i64, zone: &TimeZone) -> i64 {
    local(
        Timestamp::from_microsecond(micros).unwrap_or_default(),
        zone,
    )
    .0
}

/// One day by the clocks of a time zone.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Day {
    pub date: i64,
    /// The hour on the wall and what was counted in it, or `None` if that is not
    /// known. When the clocks are put back one comes twice.
    pub hours: Vec<(u8, Option<u64>)>,
    /// All of it is known.
    pub whole: bool,
}

impl Day {
    /// 1970-01-01 was a Thursday.
    pub fn weekend(&self) -> bool {
        (self.date + 3).rem_euclid(7) >= 5
    }

    pub fn any(&self) -> bool {
        self.hours.iter().any(|h| h.1.is_some_and(|n| n > 0))
    }

    /// The place of an hour in a reference with so many places.
    fn slot(&self, hour: u8, places: usize) -> usize {
        let day = if places == FINE {
            (self.date + 3).rem_euclid(7) as usize
        } else {
            usize::from(self.weekend())
        };
        day * 24 + usize::from(hour)
    }
}

/// What was usual in an hour of its kind.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
struct Band(u32, u64, u64, u64);

impl Band {
    fn samples(&self) -> u32 {
        self.0
    }
    /// The 5th percentile.
    fn low(&self) -> u64 {
        self.1
    }
    /// The 95th percentile.
    fn high(&self) -> u64 {
        self.3
    }
}

/// What is usual, learned from whole days and then left as it is.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct Reference {
    /// The first and the last day it was learned from, and how many.
    pub from: i64,
    pub to: i64,
    pub days: u32,
    /// By hour, first those of a working day or of a Monday: how many there were, and
    /// the 5th, 50th and 95th percentile.
    hours: Vec<Band>,
}

/// From when on an hour counts as outside: the same for everybody.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Edge {
    /// So much beyond the band, in percent of its edge.
    pub beyond: f64,
    /// Hours with fewer make no difference.
    pub least: u64,
}

/// How many hours of some days are outside of their band.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Outside {
    pub above: u32,
    pub below: u32,
}

/// The place of a percentile among so many values in order.
fn place(n: usize, percent: usize) -> usize {
    (n * percent).div_ceil(100).max(1) - 1
}

impl Reference {
    /// Learns from whole days. `None` if there are none, or one is not whole.
    pub fn learn(days: &[&Day]) -> Option<Reference> {
        Self::from(days, COARSE, |_, _, n| n)
    }

    /// The same from more days, and split into the hours of the week if `fine`. What is
    /// outside of a band here counts as its edge. So nothing can be usual by the new one
    /// that is outside by this one, however slowly it came. An hour of which too few are
    /// known keeps the band it has here, or nobody would watch it.
    pub fn finer(&self, days: &[&Day], fine: bool, edge: Edge) -> Option<Reference> {
        let more = 1.0 + edge.beyond / 100.0;
        let own = |d: &Day, h| self.hours[d.slot(h, self.hours.len())];
        let places = if fine { FINE } else { COARSE };
        let mut new = Self::from(days, places, |d, h, n| {
            let b = own(d, h);
            let high = (b.high() as f64 * more) as u64;
            let low = (b.low() as f64 / more).ceil() as u64;
            n.clamp(low, high.max(edge.least - 1).max(low))
        })?;
        // A week has every hour of it.
        for date in 0..7 {
            let d = Day {
                date,
                hours: vec![],
                whole: true,
            };
            for h in 0..24 {
                let b = &mut new.hours[d.slot(h, places)];
                if b.samples() < SAMPLES {
                    *b = own(&d, h);
                }
            }
        }
        Some(new)
    }

    fn from(
        days: &[&Day],
        places: usize,
        value: impl Fn(&Day, u8, u64) -> u64,
    ) -> Option<Reference> {
        let mut by_slot: Vec<Vec<u64>> = vec![vec![]; places];
        for d in days {
            for (h, n) in &d.hours {
                by_slot[d.slot(*h, places)].push(value(d, *h, (*n)?));
            }
        }
        by_slot.iter_mut().for_each(|v| v.sort_unstable());
        let hours = by_slot.iter().map(|v| {
            let at = |p| v.get(place(v.len(), p)).copied().unwrap_or(0);
            Band(v.len() as u32, at(5), at(50), at(95))
        });
        Some(Reference {
            from: days.first()?.date,
            to: days.last()?.date,
            days: days.len() as u32,
            hours: hours.collect(),
        })
    }

    /// Whether what was read from a file makes sense.
    pub fn sound(&self) -> bool {
        [COARSE, FINE].contains(&self.hours.len())
            && self.hours.iter().all(|b| b.1 <= b.2 && b.2 <= b.3)
            && self.from <= self.to
            && self.days > 0
    }

    /// Whether it has a place for each hour of the week.
    pub fn fine(&self) -> bool {
        self.hours.len() == FINE
    }

    /// The hours of a day that are above their band, or below it.
    pub fn which<'a>(
        &'a self,
        d: &'a Day,
        above: bool,
        edge: Edge,
    ) -> impl Iterator<Item = u8> + 'a {
        let known = d.hours.iter().filter_map(|(h, n)| Some((*h, (*n)?)));
        let more = 1.0 + edge.beyond / 100.0;
        let out = move |(h, n): &(u8, u64)| {
            let b = self.hours[d.slot(*h, self.hours.len())];
            let is = if above {
                *n as f64 > b.high() as f64 * more && *n >= edge.least
            } else {
                (*n as f64) < b.low() as f64 / more && b.low() >= edge.least
            };
            b.samples() >= SAMPLES && is
        };
        known.filter(out).map(|x| x.0)
    }

    /// Compares each hour of the whole days with its own band, and counts. `None` if
    /// fewer than `known` of the days are whole.
    pub fn count(&self, days: &[&Day], known: usize, edge: Edge) -> Option<Outside> {
        let whole: Vec<&&Day> = days.iter().filter(|d| d.whole).collect();
        let of = |above| {
            let all = whole.iter().map(|d| self.which(d, above, edge).count());
            all.sum::<usize>() as u32
        };
        (whole.len() >= known.max(1)).then(|| Outside {
            above: of(true),
            below: of(false),
        })
    }
}
