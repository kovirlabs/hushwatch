//! Whether the gaps between events are alike.

use crate::{By, CLUSTERS, Rhythm, Search, beats};

/// How far a gap may be from the middle, as a part of it. The larger, the more
/// beats it takes. With half and more, waits of people would look regular.
const WIDTHS: [f64; 5] = [0.02, 0.05, 0.1, 0.2, 0.35];

/// Looks for a period from which more gaps are near than chance can explain.
/// `sorted` are microseconds, in order.
///
/// **What chance can do.** Without memory, a gap is longer than `x` with
/// probability `exp(-x / m)`. The part of such gaps between `a` and `b` depends
/// on `m`, and is largest for one certain `m`. That largest part is used
/// ([`most_by_chance`]), so nothing has to be known of the rate, and it may
/// change from gap to gap.
pub fn by_gaps(sorted: &[i64], s: &Search) -> Option<Rhythm> {
    let mut best: Option<Rhythm> = None;
    for cluster in CLUSTERS {
        // Such a period could not be told from the groups themselves.
        if cluster * 2.0 > s.longest {
            continue;
        }
        let at = beats(sorted, cluster);
        if at.len() < s.least.max(3) {
            break;
        }
        let mut gaps: Vec<f64> = at.windows(2).map(|w| w[1] - w[0]).collect();
        gaps.sort_by(f64::total_cmp);
        let n = gaps.len();
        let tries = (n * WIDTHS.len() * CLUSTERS.len()) as f64;
        for width in WIDTHS {
            let ratio = (1.0 + width) / (1.0 - width);
            let mut to = 0;
            for from in 0..n {
                let (a, b) = (gaps[from], gaps[from] * ratio);
                while to < n && gaps[to] <= b {
                    to += 1;
                }
                let inside = to - from;
                let period = gaps[from + inside / 2];
                if inside + 1 < s.least || !(s.shortest..=s.longest).contains(&period) {
                    continue;
                }
                // No gap can be shorter than a group. The first gap has set the
                // place, so only the others say something.
                let q = most_by_chance(a - cluster, b - cluster);
                let surprise = at_least(n - 1, inside - 1, q) - tries.log10();
                if best.is_none_or(|x| surprise > x.surprise) {
                    let ends = [gaps[from], gaps[to - 1]];
                    let far = ends.map(|g| (g / period - 1.0).abs());
                    best = Some(Rhythm {
                        by: By::Gaps,
                        period,
                        spread: far[0].max(far[1]),
                        beats: at.len(),
                        first: *sorted.first()?,
                        last: *sorted.last()?,
                        surprise,
                    });
                }
            }
        }
    }
    best
}

/// The largest part of gaps without memory that can lie between `a` and `b`,
/// whatever their mean.
fn most_by_chance(a: f64, b: f64) -> f64 {
    if a <= 0.0 || b <= a {
        return 1.0;
    }
    let r = a / b;
    // exp(-a/m) - exp(-b/m) is largest where a/m = r ln(1/r) / (1 - r).
    let x = -r.ln() / (1.0 - r);
    (-x * r).exp() - (-x).exp()
}

/// Minus the decimal logarithm of the chance that of `n` at least `k` are hit,
/// each with probability `q`.
fn at_least(n: usize, k: usize, q: f64) -> f64 {
    if k == 0 || q >= 1.0 {
        return 0.0;
    }
    let (lq, lp) = (q.ln(), (1.0 - q).ln());
    // ln of n over k, then one term after the other.
    let mut ln = (0..k).fold(0.0, |s, i| s + ((n - i) as f64 / (i + 1) as f64).ln());
    ln += k as f64 * lq + (n - k) as f64 * lp;
    // The terms can be too small for a number, so the sum is relative to the first
    // one. Below the mean they grow, and the chance is near one.
    let (mut sum, mut term) = (1.0, 1.0);
    for i in k..n {
        term *= (n - i) as f64 / (i + 1) as f64 * (lq - lp).exp();
        sum += term;
    }
    (-(ln + sum.ln()) / std::f64::consts::LN_10).max(0.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chances() {
        // 2^-10, 11 of 1024, and all.
        assert!((at_least(10, 10, 0.5) - 3.0103).abs() < 1e-3);
        assert!((at_least(10, 9, 0.5) - (1024.0f64 / 11.0).log10()).abs() < 1e-9);
        assert!(at_least(10, 0, 0.5) == 0.0 && at_least(10, 1, 1.0) == 0.0);
        assert!(at_least(500, 1, 0.5) < 1e-9);
        assert!((at_least(511, 511, 0.01) - 1022.0).abs() < 1e-6);
    }

    #[test]
    fn the_worst_mean_is_found() {
        for (a, b) in [(0.7, 1.3), (0.98, 1.02), (0.1, 5.0)] {
            let part = |m: f64| (-a / m).exp() - (-b / m).exp();
            let tried = (1..4000).map(|i| part(f64::from(i) * 0.005));
            let most = tried.fold(0.0, f64::max);
            assert!((most_by_chance(a, b) - most).abs() < 1e-3, "{a} {b}");
        }
        assert_eq!(most_by_chance(0.0, 1.0), 1.0);
    }
}
