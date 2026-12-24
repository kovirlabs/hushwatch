//! What is usual for an hour of the week.
//!
//! Nothing of it is kept: it is worked out from the counts by hour. So it is the
//! same whenever and in whatever order these came in, and one of a month ago can
//! be had at any time to compare with ([`Series::between`]).

use crate::{HOUR, Series};
use jiff::Timestamp;
use jiff::tz::TimeZone;

/// Hours in a week.
pub const SLOTS: usize = 168;

/// What the hours of the same time of day weigh, in weeks: as long as there are
/// few weeks, a slot is mostly that.
const OTHERS: f64 = 2.0;

/// What is usual in one hour of the week.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Level {
    pub mean: f64,
    /// The usual distance from it, at least what chance alone makes of a count.
    pub spread: f64,
    /// In how many weeks this hour was known.
    pub weeks: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Baseline {
    /// From Monday 00:00 to Sunday 23:00, local time.
    pub slots: [Level; SLOTS],
    /// Hours that were known.
    pub known: usize,
    /// Enough days were known for it to have settled.
    pub settled: bool,
}

/// The hour of the week in which a time lies, by the clocks of a time zone. When
/// they are put back, two hours have the same number; when they are put forward,
/// one is left out that week.
pub fn slot(micros: i64, zone: &TimeZone) -> usize {
    let t = Timestamp::from_microsecond(micros).unwrap_or_default();
    let t = zone.to_datetime(t);
    t.weekday().to_monday_zero_offset() as usize * 24 + t.hour() as usize
}

/// What is left of the mean square distance of a normal distribution when its
/// outer quarters are drawn in to where they begin.
const DRAWN_IN: f64 = 0.2988;

/// Mean, mean square distance from it and number. From four values on, the
/// highest and the lowest quarter only count as much as the next value inwards.
/// So one odd week in four changes little, however odd it is.
fn usual(mut v: Vec<f64>) -> Option<(f64, f64, f64)> {
    v.sort_unstable_by(f64::total_cmp);
    let (n, k) = (v.len(), v.len() / 4);
    if k > 0 {
        let (low, high) = (v[k], v[n - 1 - k]);
        for x in &mut v {
            *x = x.clamp(low, high);
        }
    }
    let len = n as f64;
    let mean = v.iter().sum::<f64>() / len;
    let square = v.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / len;
    let square = if k > 0 { square / DRAWN_IN } else { square };
    (n > 0).then_some((mean, square, len))
}

impl Baseline {
    /// `None` if nothing is known at all. `s` has to be counts by hour.
    pub fn of(s: &Series, zone: &TimeZone, burn_in_days: u32) -> Option<Baseline> {
        if s.step != HOUR {
            return None;
        }
        let mut by_slot: Vec<Vec<f64>> = vec![vec![]; SLOTS];
        for (t, n) in s.iter() {
            if let Some(n) = n {
                by_slot[slot(t, zone)].push(n as f64);
            }
        }
        let known = by_slot.iter().map(Vec::len).sum();
        let all = usual(by_slot.concat())?;
        // The same time on working days, or at the weekend.
        let like = |i: usize| {
            let days = if i / 24 < 5 { 0..5 } else { 5..7 };
            let same: Vec<Vec<f64>> = days.map(|d| by_slot[d * 24 + i % 24].clone()).collect();
            usual(same.concat()).unwrap_or(all)
        };
        let mut slots = [Level::default(); SLOTS];
        for (i, l) in slots.iter_mut().enumerate() {
            let (m, sq, _) = like(i);
            let (own, own_sq, n) = usual(by_slot[i].clone()).unwrap_or((0.0, 0.0, 0.0));
            let mix = |own: f64, m: f64| (own * n + m * OTHERS) / (n + OTHERS);
            l.mean = mix(own, m);
            l.spread = mix(own_sq, sq).max(l.mean).sqrt();
            l.weeks = by_slot[i].len() as u32;
        }
        Some(Baseline {
            slots,
            known,
            settled: known >= burn_in_days as usize * 24,
        })
    }

    /// What is usual at a time.
    pub fn at(&self, micros: i64, zone: &TimeZone) -> Level {
        self.slots[slot(micros, zone)]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DAY, Settings};

    fn zone(name: &str) -> TimeZone {
        let s = Settings {
            time_zone: name.into(),
            ..Settings::default()
        };
        s.zone().unwrap()
    }

    fn at(s: &str) -> i64 {
        s.parse::<Timestamp>().unwrap().as_microsecond()
    }

    #[test]
    fn hours_of_the_week_follow_the_clocks() {
        let utc = zone("UTC");
        // 2026-12-07 was a Monday.
        assert_eq!(slot(at("2026-12-07T00:00:00Z"), &utc), 0);
        assert_eq!(slot(at("2026-12-13T23:59:59Z"), &utc), 167);
        let b = zone("Europe/Berlin");
        // 8 in the morning on a Monday, in winter and in summer.
        assert_eq!(slot(at("2026-12-07T07:30:00Z"), &b), 8);
        assert_eq!(slot(at("2026-07-06T06:30:00Z"), &b), 8);
        // Put back on 2026-10-25: 2 o'clock came twice.
        let six = 6 * 24;
        assert_eq!(slot(at("2026-10-25T00:00:00Z"), &b), six + 2);
        assert_eq!(slot(at("2026-10-25T01:00:00Z"), &b), six + 2);
        // Put forward on 2026-03-29: there was none.
        assert_eq!(slot(at("2026-03-29T00:59:00Z"), &b), six + 1);
        assert_eq!(slot(at("2026-03-29T01:00:00Z"), &b), six + 3);
        // Half an hour off: an hour belongs to where it begins.
        assert_eq!(slot(at("2026-12-07T00:00:00Z"), &zone("Asia/Kolkata")), 5);
        let bad = Settings {
            time_zone: "Mars/Base".into(),
            ..Settings::default()
        };
        assert!(bad.check().is_err());
    }

    /// Counts by hour from a Monday on.
    fn series(weeks: usize, f: impl Fn(usize, usize) -> Option<u64>) -> Series {
        let v = (0..weeks * SLOTS).map(|h| f(h / SLOTS, h % SLOTS));
        Series {
            start: at("2026-06-01T00:00:00Z"),
            step: HOUR,
            values: v.collect(),
        }
    }

    #[test]
    fn a_habit_is_learned_and_an_outage_is_no_quiet_time() {
        let utc = zone("UTC");
        let work = |s: usize| {
            if s / 24 < 5 && (8..18).contains(&(s % 24)) {
                100
            } else {
                4
            }
        };
        let b = Baseline::of(&series(2, |_, s| Some(work(s))), &utc, 14).unwrap();
        assert!(b.settled);
        assert_eq!(
            (b.slots[9].mean, b.slots[3].mean, b.slots[5 * 24 + 9].mean),
            (100.0, 4.0, 4.0)
        );
        assert_eq!((b.slots[9].spread, b.slots[9].weeks), (10.0, 2));
        // The whole second week and all Tuesdays are unknown.
        let some = |w, s: usize| (w == 0 && s / 24 != 1).then(|| work(s));
        let c = Baseline::of(&series(2, some), &utc, 14).unwrap();
        assert!(!c.settled);
        assert_eq!((c.slots[24 + 9].mean, c.slots[24 + 9].weeks), (100.0, 0));
        assert_eq!(c.slots[9].mean, 100.0);
        assert_eq!(Baseline::of(&series(2, |_, _| None), &utc, 14), None);
    }

    #[test]
    fn one_odd_week_changes_little_and_a_slow_rise_a_lot() {
        let utc = zone("UTC");
        let mean = |s: &Series| Baseline::of(s, &utc, 14).unwrap().slots[9].mean;
        let burst = series(8, |w, _| Some(if w == 5 { 10_000 } else { 100 }));
        assert_eq!(mean(&burst), 100.0);
        // What remains: whoever adds a little every week moves it.
        let slow = series(12, |w, _| Some(100 + 10 * w as u64));
        assert!(mean(&slow) > 150.0);
        // It shows when compared with the first weeks.
        let early = slow.between(slow.start, slow.start + 28 * DAY);
        assert_eq!(early.values.len(), 4 * SLOTS);
        assert!(mean(&early) < 120.0);
    }
}
