//! Detectors of fixed cost.

/// Beyond this, squares are no longer finite and would spoil the baseline for good.
const HUGE: f64 = 1e150;

fn sane(x: f64) -> bool {
    x.abs() <= HUGE // not true for NaN
}

/// Mean and variance, weighted toward what is recent. Scoring and learning are
/// separate, so that learning can stop.
#[derive(Debug, Clone, Default)]
pub struct Baseline {
    mean: f64,
    var: f64,
    n: u32,
}

impl Baseline {
    /// How many spreads `x` is from what is usual. None before `warmup` samples,
    /// or if `x` is no usable number.
    pub fn score(&self, x: f64, min_std: f64, warmup: u32) -> Option<f64> {
        if self.n < warmup.max(1) || !sane(x) {
            return None;
        }
        Some((x - self.mean) / self.var.sqrt().max(min_std))
    }

    /// To be called after `score`: a sample has no say about itself.
    pub fn learn(&mut self, x: f64, alpha: f64) {
        if !sane(x) {
            return;
        }
        self.n = self.n.saturating_add(1);
        // The plain mean at first.
        let a = alpha.max(1.0 / f64::from(self.n));
        let d = x - self.mean;
        self.mean += a * d;
        self.var = (1.0 - a) * (self.var + a * d * d);
    }
}

/// The highest level that was usual lately. Learning a silence does not lower it,
/// so a host that comes back is still known.
#[derive(Debug, Clone, Default)]
pub struct Remembered {
    high: Baseline,
    /// Samples since one was as high as that.
    since: u32,
}

impl Remembered {
    /// Spreads above it; `z`, those above what is usual now, if that is less or
    /// nothing is remembered yet.
    pub fn above(&self, z: f64, x: f64, min_std: f64) -> f64 {
        self.high.score(x, min_std, 1).map_or(z, |high| high.min(z))
    }

    /// Once for each sample, learned or not. `now` takes its place if it is higher,
    /// or if no sample was as high for `keep` of them.
    pub fn update(&mut self, now: &Baseline, x: f64, warmup: u32, keep: u32) {
        self.since = if x >= self.high.mean {
            0
        } else {
            self.since.saturating_add(1)
        };
        let better = self.high.n == 0 || now.mean >= self.high.mean;
        if now.n >= warmup.max(1) && (better || self.since > keep) {
            self.high = now.clone();
            self.since = 0;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Drift {
    Up,
    Down,
}

/// Two-sided CUSUM over z-scores: adds up small shifts that last.
#[derive(Debug, Clone, Default)]
pub struct Cusum {
    hi: f64,
    lo: f64,
}

impl Cusum {
    /// Begins anew after it fired, so that drift that lasts fires again.
    pub fn push(&mut self, z: f64, k: f64, h: f64, clip: f64) -> Option<Drift> {
        if !z.is_finite() {
            return None;
        }
        let z = z.clamp(-clip, clip);
        self.hi = (self.hi + z - k).max(0.0);
        self.lo = (self.lo - z - k).max(0.0);
        let out = if self.hi > h {
            Drift::Up
        } else if self.lo > h {
            Drift::Down
        } else {
            return None;
        };
        *self = Cusum::default();
        Some(out)
    }
}
