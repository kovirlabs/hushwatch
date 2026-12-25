//! Whether events keep to a grid.

use crate::{By, CLUSTERS, Rhythm, Search, beats};
use std::f64::consts::{LN_2, TAU};

/// Steps for each turn by which two frequencies must differ to be told apart.
const FINE: usize = 4;
/// Neighbours on each side with which a frequency is compared, in such turns,
/// and those next to it that are left out because the peak reaches there.
const AROUND: usize = 16;
const BESIDE: usize = 2;
/// Seconds of a day. People, and jobs that are started for them, have times of the
/// day, so there is a grid of a day and of half a day in much that has no rhythm
/// of its own.
const DAY: f64 = 86_400.0;

/// Adds up the events as if each were a hand of a clock that turns once in
/// `period` seconds, squares it and divides by their number. For events by
/// chance it is 1 on average, and as many as there are events for a perfect
/// beat. `at` are seconds. (The Lomb-Scargle periodogram is this for events that
/// have no size.)
pub fn power(at: &[f64], period: f64) -> f64 {
    let sum = at.iter().fold((0.0, 0.0), |(c, s), t| {
        let (sin, cos) = (TAU * (t / period).fract()).sin_cos();
        (c + cos, s + sin)
    });
    (sum.0 * sum.0 + sum.1 * sum.1) / at.len().max(1) as f64
}

/// Looks for a period with more power than chance and than its neighbours have:
/// what comes in bursts has power everywhere, a grid only at one place.
/// `sorted` are microseconds, in order.
pub fn by_phase(sorted: &[i64], s: &Search) -> Option<Rhythm> {
    let mut best: Option<Rhythm> = None;
    let mut before = usize::MAX;
    for cluster in CLUSTERS {
        let at = beats(sorted, cluster);
        let n = at.len();
        if n < s.least.max(3) {
            break;
        }
        // Nothing was taken together, so all is as before.
        if n == before {
            continue;
        }
        before = n;
        let span = at[n - 1];
        // Half of the beats may be missing, and there may be three other events
        // for each beat. A group must be short beside the period.
        let shortest = s.shortest.max(cluster * 4.0).max(span / (2 * n) as f64);
        let longest = s.longest.min(span * 4.0 / n as f64);
        if shortest >= longest {
            continue;
        }
        let step = 1.0 / (span * FINE as f64);
        let from = (1.0 / longest / step).floor().max(1.0) as usize;
        let to = (1.0 / shortest / step).ceil() as usize;
        // Some more on both sides, to compare with.
        let edge = AROUND * FINE;
        let low = from.saturating_sub(edge).max(FINE);
        let all = powers(&at, step, low, to + edge);
        let tries = ((to - from + 1) * CLUSTERS.len()) as f64;
        for f in from.max(low)..=to {
            let p = all[f - low];
            // Most are far too small to be worth a comparison.
            if p < 4.0 || best.is_some_and(|b| surprise(p, tries) <= b.surprise) {
                continue;
            }
            let surprise = surprise(p / noise(&all, f - low), tries);
            let turns = f as f64 / FINE as f64;
            if best.is_some_and(|b| surprise <= b.surprise) || of_a_day(turns, span) {
                continue;
            }
            if let Some(period) = slowest(&at, 1.0 / (f as f64 * step), p, s.longest) {
                best = Some(Rhythm {
                    by: By::Phase,
                    period,
                    spread: spread(p, n),
                    beats: n,
                    first: *sorted.first()?,
                    last: *sorted.last()?,
                    surprise,
                });
            }
        }
    }
    best
}

/// Whether something that turns so often in `span` cannot be told from the first
/// two tones of a day. Such a beat can still be found by its gaps.
fn of_a_day(turns: f64, span: f64) -> bool {
    [1.0, 2.0]
        .iter()
        .any(|k| (turns - k * span / DAY).abs() < BESIDE as f64)
}

/// The period of which this may be an overtone, and whether that is slower than
/// what is looked for. A beat of an hour without any chance in it looks like one of
/// half an hour, too. And the hours in which people are awake look like a beat of
/// twelve hours, but also like one of a day.
fn slowest(at: &[f64], period: f64, p: f64, longest: f64) -> Option<f64> {
    let mut best = period;
    for k in 2..=8 {
        let slow = period * f64::from(k);
        let q = power(at, slow);
        if slow > longest && q > p / 3.0 {
            return None;
        }
        if slow <= longest && q > p * 0.8 {
            best = slow;
        }
    }
    Some(best)
}

/// The chance that events without memory have this power is `exp(-power)`.
fn surprise(power: f64, tries: f64) -> f64 {
    (power / std::f64::consts::LN_10 - tries.log10()).max(0.0)
}

/// Events whose hands are turned together.
const TOGETHER: usize = 8;

/// The powers at `low * step` to `high * step`. The hand of an event turns by the
/// same angle from each step to the next, so that sines are needed only once.
fn powers(at: &[f64], step: f64, low: usize, high: usize) -> Vec<f64> {
    let mut sums = vec![(0.0, 0.0); high - low + 1];
    for some in at.chunks(TOGETHER) {
        let (mut x, mut y) = ([0.0; TOGETHER], [0.0; TOGETHER]);
        let (mut dx, mut dy) = ([0.0; TOGETHER], [0.0; TOGETHER]);
        for (i, t) in some.iter().enumerate() {
            let hand = |turns: f64| (TAU * turns.fract()).sin_cos();
            (y[i], x[i]) = hand(t * step * low as f64);
            (dy[i], dx[i]) = hand(t * step);
        }
        for sum in &mut sums {
            sum.0 += x.iter().sum::<f64>();
            sum.1 += y.iter().sum::<f64>();
            for i in 0..TOGETHER {
                let turned = x[i] * dx[i] - y[i] * dy[i];
                y[i] = x[i] * dy[i] + y[i] * dx[i];
                x[i] = turned;
            }
        }
    }
    let n = at.len() as f64;
    sums.iter().map(|(c, s)| (c * c + s * s) / n).collect()
}

/// What is usual around place `i`: the median, made into a mean, and at least the
/// 1 that chance gives.
fn noise(all: &[f64], i: usize) -> f64 {
    let (near, far) = (BESIDE * FINE, AROUND * FINE);
    let left = i.saturating_sub(far)..i.saturating_sub(near);
    let right = (i + near + 1).min(all.len())..(i + far + 1).min(all.len());
    let mut v: Vec<f64> = left.chain(right).map(|i| all[i]).collect();
    if v.is_empty() {
        return 1.0;
    }
    v.sort_by(f64::total_cmp);
    (v[v.len() / 2] / LN_2).max(1.0)
}

/// How far beats are from the grid, for a bell curve around it, as a part of the
/// period.
fn spread(power: f64, n: usize) -> f64 {
    let along = (power / n as f64).sqrt().clamp(1e-9, 1.0);
    ((-2.0 * along.ln()).sqrt() / TAU).min(0.5)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn powers_are_the_same_both_ways() {
        let at: Vec<f64> = (0..200).map(|i| f64::from(i * i % 977) * 3.7).collect();
        let step = 1.0 / 14_000.0;
        for (i, p) in powers(&at, step, 7, 900).iter().enumerate() {
            let q = power(&at, 1.0 / (step * (i + 7) as f64));
            assert!((p - q).abs() < 1e-6, "{i}: {p} {q}");
        }
    }

    #[test]
    fn a_perfect_beat() {
        let at: Vec<f64> = (0..50).map(|i| f64::from(i) * 60.0).collect();
        assert!((power(&at, 60.0) - 50.0).abs() < 1e-6);
        assert!(power(&at, 47.0) < 1.0);
        assert!(spread(50.0, 50) < 1e-3);
    }
}
