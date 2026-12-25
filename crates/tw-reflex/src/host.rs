//! The reflex of one host.

use crate::Now;
use crate::config::Config;
use crate::evidence::Evidence;
use crate::samples::Samples;
use crate::track::{Heat, Level, Proven};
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

/// `proven` knows only completed exchanges and goes up to Act; `any` knows all there
/// is and cannot go beyond Watch. The level is the higher of the two. `proven` takes
/// nothing but [`Proof`](crate::evidence::Proof), and `tick` tells it the time only,
/// so it does exactly what it would without samples and without forged evidence.
#[derive(Debug, Clone)]
pub struct HostReflex<const N: usize> {
    cfg: Arc<Config<N>>,
    samples: Samples<N>,
    proven: Proven,
    any: Heat,
    told: Level,
    odd_times: OddTimes,
}

impl<const N: usize> HostReflex<N> {
    pub fn new(cfg: Arc<Config<N>>, now: Now) -> Self {
        HostReflex {
            cfg,
            samples: Samples::new(now),
            proven: Proven::new(now),
            any: Heat::new(now),
            told: Level::Quiet,
            odd_times: OddTimes::default(),
        }
    }

    /// The level now. It changes without any event, so it depends on the time.
    pub fn level(&self, now: Now) -> Level {
        let any = if self.any.watched(&self.cfg, now) {
            Level::Watch
        } else {
            Level::Quiet
        };
        any.max(self.proven.level(&self.cfg, now))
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
        // Without proof not even its clock moves.
        if let Some(proof) = e.proof() {
            self.proven.add(&self.cfg, now, age, proof);
        }
        if e.any > 0.0 {
            self.any.add(&self.cfg, now, age, e.any);
        }
        self.tell(now)
    }

    /// The samples of one interval, which lead to Watch at most. To be called for
    /// quiet ones too, or silence is not seen.
    pub fn tick(&mut self, now: Now, x: [f64; N]) -> Option<Transition> {
        self.proven.pass(now);
        let hold = self.proven.level(&self.cfg, now) > Level::Quiet;
        self.samples.tick(&self.cfg, now, x, hold, &mut self.any);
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
