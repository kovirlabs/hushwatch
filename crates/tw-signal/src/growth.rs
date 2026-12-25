//! Something that goes on for longer than chance would let it: the numbers alone,
//! without devices or files.
//!
//! What people and programs send differs from day to day by much more than what a
//! careful thief takes. So nothing here adds up amounts. [`rise`] counts days on
//! which there was more than on three of four days before, however much more, and
//! [`shift`] compares how the hours are spread between nothing and much.

/// A day is higher than three of four days before with this chance, if nothing
/// has changed, and with [`CHANGED`] if something has.
const USUAL: f64 = 0.25;
const CHANGED: f64 = 0.9;

/// A day, or an hour, with what was counted in it.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Counted {
    pub n: f64,
    /// All of it was counted. If not, there was at least this.
    pub whole: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Rise {
    /// The upper side of a CUSUM: how many times likelier it is, as a logarithm,
    /// that something has changed than that nothing has.
    pub sum: f64,
    /// The day on which it began, as a place in the window.
    pub since: usize,
    /// Three of four days before had no more than this.
    pub usual: f64,
    /// The average of the days since then.
    pub now: f64,
}

/// The sum after so many days with more, one after the other.
pub fn most(days: u32) -> f64 {
    f64::from(days) * (CHANGED / USUAL).ln() - 1e-6
}

/// The value that three of four do not exceed.
fn quarter(mut v: Vec<f64>) -> Option<f64> {
    v.sort_unstable_by(f64::total_cmp);
    v.get((v.len() * 3).div_ceil(4).checked_sub(1)?).copied()
}

/// Days after days with more than before. `least` is what a day has to be above
/// the usual, and `times` how many times that. `None` if fewer than `known` days
/// before are known.
pub fn rise(
    before: &[Counted],
    window: &[Counted],
    known: usize,
    least: f64,
    times: f64,
) -> Option<Rise> {
    let all: Vec<f64> = before.iter().filter(|c| c.whole).map(|c| c.n).collect();
    if all.len() < known.max(1) {
        return None;
    }
    let usual = quarter(all)?;
    let more = usual * times + least;
    let mut r = Rise {
        usual,
        ..Rise::default()
    };
    for (i, c) in window.iter().enumerate() {
        let step = if c.n > more {
            (CHANGED / USUAL).ln()
        } else if c.whole {
            ((1.0 - CHANGED) / (1.0 - USUAL)).ln()
        } else {
            continue;
        };
        if r.sum <= 0.0 {
            r.since = i;
        }
        r.sum = (r.sum + step).max(0.0);
    }
    let since = &window[r.since.min(window.len())..];
    r.now = since.iter().map(|c| c.n).sum::<f64>() / since.len().max(1) as f64;
    Some(r)
}

/// By how much the hours have moved up: the greatest difference, over all amounts
/// from `least` on, between the part of the hours above it now and before (one
/// side of the distance of Kolmogorov and Smirnov).
pub fn shift(before: &[f64], now: &[f64], least: f64) -> f64 {
    if before.is_empty() || now.is_empty() {
        return 0.0;
    }
    let sorted = |v: &[f64]| {
        let mut v = v.to_vec();
        v.sort_unstable_by(f64::total_cmp);
        v
    };
    let (a, b) = (sorted(now), sorted(before));
    let above = |v: &[f64], x: f64| {
        let i = v.partition_point(|y| *y <= x);
        (v.len() - i) as f64 / v.len() as f64
    };
    let mut at: Vec<f64> = b.iter().copied().filter(|x| *x > least).collect();
    at.push(least);
    at.dedup();
    (at.iter().map(|x| above(&a, *x) - above(&b, *x))).fold(0.0, f64::max)
}

/// The greatest [`shift`] of a part of `days` against the rest: what is ordinary
/// for this one. Parts are ten days, or half of them if there are fewer than 20.
pub fn own_shift(days: &[Vec<f64>], least: f64) -> f64 {
    let parts = (days.len() / 10).max(2);
    let size = days.len().div_ceil(parts).max(1);
    let part = |i: usize| {
        let (a, b) = (i * size, ((i + 1) * size).min(days.len()));
        let rest = [&days[..a.min(b)], &days[b..]].concat().concat();
        shift(&rest, &days[a.min(b)..b].concat(), least)
    };
    (0..parts).map(part).fold(0.0, f64::max)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn days(v: &[f64]) -> Vec<Counted> {
        v.iter().map(|n| Counted { n: *n, whole: true }).collect()
    }

    #[test]
    fn days_with_more_add_up() {
        let before = days(&[0.0, 5.0, 1.0, 9.0, 2.0, 3.0, 4.0, 2.0, 1.0, 100.0]);
        let r = |w: &[f64]| rise(&before, &days(w), 10, 1.0, 1.0).unwrap();
        let up = (CHANGED / USUAL).ln();
        // Eight of ten are no more than 5, and one more is needed.
        assert_eq!(r(&[7.0; 10]).usual, 5.0);
        assert!((r(&[7.0; 10]).sum - 10.0 * up).abs() < 1e-9);
        assert_eq!(r(&[6.0; 10]).sum, 0.0);
        // How much more plays no part: one great day is one day.
        assert!((r(&[0.0, 1e9]).sum - up).abs() < 1e-9);
        assert_eq!(r(&[7.0, 0.0, 0.0, 7.0, 8.0]).since, 3);
        assert_eq!(r(&[7.0, 0.0, 0.0, 7.0, 9.0]).now, 8.0);
        assert_eq!(rise(&before[1..], &days(&[7.0]), 10, 1.0, 1.0), None);
    }

    #[test]
    fn a_day_that_was_partly_seen_only_counts_if_it_was_more() {
        let before = days(&[1.0; 10]);
        let part = |n| Counted { n, whole: false };
        let one = days(&[5.0]);
        let with = |c| rise(&before, &[one[0], c, one[0]], 10, 1.0, 1.0);
        let up = (CHANGED / USUAL).ln();
        assert!((with(part(0.0)).unwrap().sum - 2.0 * up).abs() < 1e-9);
        assert!((with(part(4.0)).unwrap().sum - 3.0 * up).abs() < 1e-9);
        let unknown = [part(9.0); 10];
        assert_eq!(rise(&unknown, &one, 10, 1.0, 1.0), None);
    }

    #[test]
    fn hours_that_move_up() {
        let quiet = [vec![0.0; 16], vec![5.0; 8]].concat();
        assert_eq!(shift(&quiet, &quiet, 0.1), 0.0);
        // A little in each hour that was empty.
        let more: Vec<f64> = quiet.iter().map(|x| x + 0.2).collect();
        assert!((shift(&quiet, &more, 0.1) - 16.0 / 24.0).abs() < 1e-9);
        // Less is no shift, nor is what is below the least.
        assert_eq!(shift(&more, &quiet, 0.1), 0.0);
        assert_eq!(shift(&quiet, &more, 0.5), 8.0 / 24.0);
        assert_eq!(shift(&[], &more, 0.1), 0.0);
        let odd = [vec![quiet.clone(); 10], vec![more; 10]].concat();
        assert!((own_shift(&odd, 0.1) - 16.0 / 24.0).abs() < 1e-9);
        assert_eq!(own_shift(&vec![quiet; 14], 0.1), 0.0);
        assert_eq!(own_shift(&[], 0.1), 0.0);
    }
}
