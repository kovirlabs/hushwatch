//! Time, charge and Watch.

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
    fn new(t: i64) -> Charge {
        Charge { sum: 0.0, mark: t }
    }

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

/// Charge from anything at all. There is no Act here: it is watched, or not.
#[derive(Debug, Clone)]
pub(crate) struct Heat {
    clock: Clock,
    charge: Charge,
    watch: bool,
}

impl Heat {
    pub(crate) fn new(now: Now) -> Heat {
        let clock = Clock::new(now);
        let charge = Charge::new(clock.t);
        Heat {
            clock,
            charge,
            watch: false,
        }
    }

    pub(crate) fn watched<const N: usize>(&self, cfg: &Config<N>, now: Now) -> bool {
        let t = self.clock.peek(now);
        self.watch && self.charge.reaches(&cfg.drain, t, cfg.set.watch_off)
    }

    pub(crate) fn value<const N: usize>(&self, cfg: &Config<N>, now: Now) -> f64 {
        self.charge.value(&cfg.drain, self.clock.peek(now))
    }

    pub(crate) fn add<const N: usize>(
        &mut self,
        cfg: &Config<N>,
        now: Now,
        age: i64,
        charge: f64,
    ) -> bool {
        // First what has drained away until now: otherwise it would depend on how
        // often somebody looked.
        let before = self.watched(cfg, now);
        let t = self.clock.go(now);
        self.charge.add(&cfg.drain, t, age, charge, cfg.set.most);
        self.watch = before || self.charge.reaches(&cfg.drain, t, cfg.set.watch_on);
        self.watch
    }
}
