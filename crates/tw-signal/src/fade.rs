//! Something that becomes less and less without ever falling silent.
//!
//! The lower side of a CUSUM over days. Each day is compared with what the first
//! weeks that are kept would let one expect for its hours. A day adds at most 1,
//! however little there was, and takes away as much as it was better: so the sum
//! tells for how many days it has been too little, and one odd day, or a week of
//! holidays, is not enough.

use crate::{Baseline, DAY, HOUR, Series};
use jiff::tz::TimeZone;

/// Weeks from which the expectation is taken.
const FIRST: i64 = 28;
/// Hours of a day that have to be known, and events to be expected in them.
const HOURS: usize = 12;
const EVENTS: f64 = 20.0;
/// Days differ at least by this much, as a logarithm: about a sixth.
const LEAST: f64 = 0.15;

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Fade {
    /// Days for which it has been too little, by weight.
    pub sum: f64,
    /// What part of the expected there was on the last day.
    pub left: f64,
}

/// `hours` are counts by hour up to the end of a day. `None` if too little is
/// known, or if there was nothing at all on the last day, which is a silence.
pub(crate) fn fade(hours: &Series, zone: &TimeZone, burn_in_days: u32) -> Option<Fade> {
    let from = (hours.start + DAY - 1).div_euclid(DAY) * DAY;
    let first = hours.between(from, from + FIRST.max(i64::from(burn_in_days)) * DAY);
    let b = Baseline::of(&first, zone, burn_in_days).filter(|b| b.settled)?;
    // The logarithm of what there was, as a part of what was to be expected.
    let day = |s: &[(i64, Option<u64>)]| {
        let known = s.iter().filter_map(|(t, n)| Some((*t, (*n)? as f64)));
        let known: Vec<(i64, f64)> = known.collect();
        let mean: f64 = known.iter().map(|(t, _)| b.at(*t, zone).mean).sum();
        let is: f64 = known.iter().map(|k| k.1).sum();
        (known.len() >= HOURS && mean >= EVENTS).then(|| ((is + 1.0) / (mean + 1.0)).ln())
    };
    let all: Vec<(i64, Option<u64>)> = hours.between(from, i64::MAX - HOUR).iter().collect();
    let days: Vec<Option<f64>> = all.chunks_exact(24).map(day).collect();
    let last = all.chunks_exact(24).last()?;
    if last.iter().filter_map(|h| h.1).all(|n| n == 0) {
        return None;
    }
    // Half of the days are closer than this.
    let mut off: Vec<f64> = days
        .iter()
        .take(first.values.len() / 24)
        .flatten()
        .copied()
        .collect();
    off.iter_mut().for_each(|x| *x = x.abs());
    off.sort_unstable_by(f64::total_cmp);
    let spread = (off.get(off.len() / 2)? * 1.48).max(LEAST);
    let mut sum: f64 = 0.0;
    for d in days.iter().flatten() {
        sum = (sum + (-d / spread - 1.0).min(1.0)).max(0.0);
    }
    Some(Fade {
        sum,
        left: (*days.last()?)?.exp(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tw_testgen::message::Rng;

    fn of(days: i64, n: impl Fn(i64, i64) -> u64) -> Option<Fade> {
        let mut r = Rng::new(5);
        let v = (0..days * 24).map(|h| {
            let n = n(h / 24, h % 24);
            Some(n * r.range(70, 130) / 100)
        });
        let s = Series {
            start: 20_605 * DAY,
            step: HOUR,
            values: v.collect(),
        };
        fade(&s, &TimeZone::UTC, 14)
    }

    #[test]
    fn less_and_less_adds_up() {
        let slow = |d: i64, _| (100.0 * 0.96f64.powi((d - 28).max(0) as i32)) as u64;
        assert!(of(35, slow).unwrap().sum < 7.0);
        let f = of(60, slow).unwrap();
        assert!(f.sum >= 14.0 && f.left < 0.4, "{f:?}");
    }

    #[test]
    fn habits_and_holidays_do_not() {
        let week = |d: i64, h: i64| {
            if d % 7 < 5 && (8..18).contains(&h) {
                200
            } else {
                20
            }
        };
        assert!(of(85, week).unwrap().sum < 3.0);
        // Ten days as quiet as a weekend, and back again.
        let away = |d: i64, h| {
            if (50..60).contains(&d) {
                20
            } else {
                week(d, h)
            }
        };
        assert!(of(60, away).unwrap().sum <= 10.0);
        assert!(of(80, away).unwrap().sum < 3.0);
        // Gone is not faded, and two weeks are not enough to know.
        assert_eq!(of(60, |d, _| if d < 50 { 100 } else { 0 }), None);
        assert_eq!(of(13, |_, _| 100), None);
    }
}
