//! Time, charge and level.

use crate::Now;
use crate::config::{Config, Drain};

/// Time that only goes forward. If the clock is put back, no time passes at that
/// moment, and it goes on from there. While that does not happen it is the clock's.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Clock {
    last: i64,
    t: i64,
}

impl Clock {
    /// More than this at once counts as this. Without it one absurd time would be
    /// the end of time.
    const STEP: i64 = 1000 * 365 * 86_400 * crate::SECOND;

    pub(crate) fn new(now: Now) -> Clock {
        let t = now.0.clamp(-(1 << 61), 1 << 61);
        Clock { last: now.0, t }
    }

    pub(crate) fn peek(&self, now: Now) -> i64 {
        let gone = now.0.saturating_sub(self.last).clamp(0, Self::STEP);
        self.t.saturating_add(gone)
    }

    pub(crate) fn go(&mut self, now: Now) -> i64 {
        self.t = self.peek(now);
        self.last = now.0;
        self.t
    }
}

/// Charge that drains. It is kept as what it would have been at `mark`, a time
/// that depends only on what time it is now. So looking at it, or adding to it, at
/// one more moment never makes it smaller, not even in the last digit.
#[derive(Debug, Clone)]
struct Charge {
    sum: f64,
    mark: i64,
}

impl Charge {
    /// The sum by the mark that belongs to `t`, that mark, and by how much a
    /// charge of 1 at `t` counts there.
    fn at(&self, d: &Drain, t: i64) -> (f64, i64, f64) {
        let mark = t.div_euclid(d.span).saturating_mul(d.span);
        let mut sum = self.sum;
        // In single steps, so that it does not matter how often one looked. After
        // 40 nothing is left of anything.
        for _ in 0..(mark.saturating_sub(self.mark) / d.span).min(40) {
            sum *= (-Drain::TAUS).exp();
        }
        (sum, mark, d.left(mark.saturating_sub(t)))
    }

    fn add(&mut self, d: &Drain, t: i64, age: i64, charge: f64, most: f64) {
        let (sum, mark, one) = self.at(d, t);
        let grown = sum + charge * d.left(mark.saturating_sub(t).saturating_add(age));
        self.sum = sum.max(grown.min(most * one));
        self.mark = mark;
    }

    fn reaches(&self, d: &Drain, t: i64, threshold: f64) -> bool {
        let (sum, _, one) = self.at(d, t);
        // A hair less, for 4 + 6 to reach 10.
        sum >= threshold * (1.0 - 1e-12) * one
    }

    fn value(&self, d: &Drain, t: i64) -> f64 {
        let (sum, _, one) = self.at(d, t);
        sum / one
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Quiet,
    Watch,
    Act,
}

/// Charge from one kind of evidence, and the level it has led to.
#[derive(Debug, Clone)]
pub(crate) struct Track {
    clock: Clock,
    charge: Charge,
    level: Level,
    /// The last step up.
    up: i64,
}

impl Track {
    pub(crate) fn new(now: Now) -> Track {
        let clock = Clock::new(now);
        Track {
            clock,
            charge: Charge {
                sum: 0.0,
                mark: clock.t,
            },
            level: Level::Quiet,
            up: clock.t,
        }
    }

    /// The level as it is now, after draining. Changes nothing.
    pub(crate) fn level<const N: usize>(&self, cfg: &Config<N>, now: Now) -> Level {
        let t = self.clock.peek(now);
        let holds = |off| self.charge.reaches(&cfg.drain, t, off);
        if self.level == Level::Act && holds(cfg.set.act_off) {
            Level::Act
        } else if self.level >= Level::Watch && holds(cfg.set.watch_off) {
            Level::Watch
        } else {
            Level::Quiet
        }
    }

    pub(crate) fn value<const N: usize>(&self, cfg: &Config<N>, now: Now) -> f64 {
        self.charge.value(&cfg.drain, self.clock.peek(now))
    }

    /// Drains, then adds, then takes at most one step up, and none above `top`.
    pub(crate) fn add<const N: usize>(
        &mut self,
        cfg: &Config<N>,
        now: Now,
        age: i64,
        charge: f64,
        top: Level,
    ) -> Level {
        // First what has drained away until now: otherwise the level would depend
        // on how often somebody looked.
        let before = self.level(cfg, now);
        let t = self.clock.go(now);
        self.charge.add(&cfg.drain, t, age, charge, cfg.set.most);
        let reaches = |on| self.charge.reaches(&cfg.drain, t, on);
        self.level = match before {
            Level::Quiet if reaches(cfg.set.watch_on) => Level::Watch,
            Level::Watch
                if top == Level::Act
                    && reaches(cfg.set.act_on)
                    && t.saturating_sub(self.up) >= cfg.cooldown =>
            {
                Level::Act
            }
            same => same,
        };
        if self.level > before {
            self.up = t;
        }
        self.level
    }
}
