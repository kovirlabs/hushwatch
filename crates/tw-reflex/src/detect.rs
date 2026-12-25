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
