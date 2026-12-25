//! The reflex of one host.

use crate::Now;
use crate::config::Config;
use crate::detect::{Baseline, Cusum, Drift};
use crate::evidence::{Basis, Evidence};
use crate::track::{Level, Track};
use std::sync::Arc;

/// A change of level.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Transition {
    pub at: Now,
    pub from: Level,
    pub to: Level,
    /// All charge at that time,
    pub charge: f64,
    /// and that from completed exchanges, which alone decides about Act.
    pub proven: f64,
}

/// Events whose time was further than `max_age` from the clock. They counted all
/// the same. If these grow, a clock is wrong somewhere.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OddTimes {
    pub ahead: u64,
    pub old: u64,
}

#[derive(Debug, Clone)]
struct Channel {
    fast: Baseline,
    slow: Baseline,
    cusum: Cusum,
    /// What this feature itself has contributed. Only this, and proven evidence,
    /// stops it from learning.
    odd: Track,
    frozen: u32,
}

/// Two tracks: `proven` knows only completed exchanges and goes up to Act; `any`
/// knows all evidence and goes up to Watch. The level is the higher of the two.
/// Nothing that can be forged is ever written to `proven`, so whatever it does, it
/// does exactly as if there had been no forged evidence.
#[derive(Debug, Clone)]
pub struct HostReflex<const N: usize> {
    cfg: Arc<Config<N>>,
    channels: [Channel; N],
    proven: Track,
    any: Track,
    told: Level,
    odd_times: OddTimes,
}

impl<const N: usize> HostReflex<N> {
    pub fn new(cfg: Arc<Config<N>>, now: Now) -> Self {
        HostReflex {
            cfg,
            channels: std::array::from_fn(|_| Channel {
                fast: Baseline::default(),
                slow: Baseline::default(),
                cusum: Cusum::default(),
                odd: Track::new(now),
                frozen: 0,
            }),
            proven: Track::new(now),
            any: Track::new(now),
            told: Level::Quiet,
            odd_times: OddTimes::default(),
        }
    }

    /// The level now. Charge drains without any event, so it depends on the time.
    pub fn level(&self, now: Now) -> Level {
        let proven = self.proven.level(&self.cfg, now);
        proven.max(self.any.level(&self.cfg, now))
    }

    pub fn odd_times(&self) -> OddTimes {
        self.odd_times
    }

    /// Something happened. `at` is the time in the event, which may be wrong: ahead
    /// of the clock it counts as now, and long ago as `max_age` ago.
    pub fn event(&mut self, now: Now, at: i64, e: Evidence) -> Option<Transition> {
        let age = now.0.saturating_sub(at);
        if age > self.cfg.max_age {
            self.odd_times.old += 1;
        } else if age < -self.cfg.max_age {
            self.odd_times.ahead += 1;
        }
        let age = age.clamp(0, self.cfg.max_age);
        // Only if there is some: not even its clock moves for forged evidence.
        if e.proven > 0.0 {
            self.proven.add(&self.cfg, now, age, e.proven, Level::Act);
        }
        if e.any > 0.0 {
            self.any.add(&self.cfg, now, age, e.any, Level::Watch);
        }
        self.tell(now)
    }

    /// The samples of one interval. To be called for quiet ones too, or silence is
    /// not seen.
    pub fn tick(&mut self, now: Now, x: [f64; N]) -> Option<Transition> {
        let cfg = &*self.cfg;
        let set = &cfg.set;
        let mut any = 0.0;
        let mut proven = 0.0;
        let mut odd = [Level::Quiet; N];
        for (i, c) in self.channels.iter_mut().enumerate() {
            let f = &set.features[i];
            let (mut up, mut down) = (0.0, 0.0);
            if let Some(z) = c.fast.score(x[i], f.min_std, set.fast_warmup) {
                let charge = (z.abs() - set.z_floor).clamp(0.0, set.z_cap);
                *(if z > 0.0 { &mut up } else { &mut down }) += charge;
            }
            if let Some(z) = c.slow.score(x[i], f.min_std, set.slow_warmup) {
                match c.cusum.push(z, set.cusum_k, set.cusum_h, set.cusum_clip) {
                    Some(Drift::Up) => up += set.drift_charge,
                    Some(Drift::Down) => down += set.drift_charge,
                    None => {}
                }
            }
            odd[i] = c.odd.add(cfg, now, 0, up + down, Level::Watch);
            any += up + down;
            // Less than usual proves nothing: a host falls silent when it is
            // switched off, or when somebody else keeps it from the network.
            if f.basis == Basis::Exchange {
                proven += up;
            }
        }
        let level = self.proven.add(cfg, now, 0, proven, Level::Act);
        self.any.add(cfg, now, 0, any, Level::Watch);
        for (i, c) in self.channels.iter_mut().enumerate() {
            if level.max(odd[i]) == Level::Quiet {
                c.frozen = 0;
            } else {
                c.frozen = c.frozen.saturating_add(1);
            }
            if c.frozen == 0 || c.frozen > set.max_freeze {
                c.fast.learn(x[i], set.fast_alpha);
                c.slow.learn(x[i], set.slow_alpha);
            }
        }
        self.tell(now)
    }

    fn tell(&mut self, now: Now) -> Option<Transition> {
        let to = self.level(now);
        let from = std::mem::replace(&mut self.told, to);
        (from != to).then(|| Transition {
            at: now,
            from,
            to,
            charge: self.any.value(&self.cfg, now),
            proven: self.proven.value(&self.cfg, now),
        })
    }
}
