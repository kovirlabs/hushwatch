//! What stands out in the numbers sampled for a host.

use crate::Now;
use crate::config::Config;
use crate::detect::{Baseline, Cusum};
use crate::track::Heat;

#[derive(Debug, Clone)]
struct Channel {
    fast: Baseline,
    slow: Baseline,
    cusum: Cusum,
    /// What this number itself has contributed. Only this, and proof, stops it from
    /// learning.
    odd: Heat,
    frozen: u32,
}

#[derive(Debug, Clone)]
pub(crate) struct Samples<const N: usize>([Channel; N]);

impl<const N: usize> Samples<N> {
    pub(crate) fn new(now: Now) -> Self {
        Samples(std::array::from_fn(|_| Channel {
            fast: Baseline::default(),
            slow: Baseline::default(),
            cusum: Cusum::default(),
            odd: Heat::new(now),
            frozen: 0,
        }))
    }

    /// Scores, then learns. `hold`: something was proven, so nothing is to be
    /// learned as usual. All that comes out goes into `any`.
    pub(crate) fn tick(
        &mut self,
        cfg: &Config<N>,
        now: Now,
        x: [f64; N],
        hold: bool,
        any: &mut Heat,
    ) {
        let set = &cfg.set;
        let mut sum = 0.0;
        for ((c, x), min_std) in self.0.iter_mut().zip(x).zip(set.min_std) {
            let mut charge = 0.0;
            if let Some(z) = c.fast.score(x, min_std, set.fast_warmup) {
                charge += (z.abs() - set.z_floor).clamp(0.0, set.z_cap);
            }
            if let Some(z) = c.slow.score(x, min_std, set.slow_warmup)
                && c.cusum.push(z, set.cusum_k, set.cusum_h, set.cusum_clip)
            {
                charge += set.drift_charge;
            }
            sum += charge;
            if c.odd.add(cfg, now, 0, charge) || hold {
                c.frozen = c.frozen.saturating_add(1);
            } else {
                c.frozen = 0;
            }
            if c.frozen == 0 || c.frozen > set.max_freeze {
                c.fast.learn(x, set.fast_alpha);
                c.slow.learn(x, set.slow_alpha);
            }
        }
        any.add(cfg, now, 0, sum);
    }
}
