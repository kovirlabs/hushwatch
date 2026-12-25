//! Time, charge and level.

use crate::Now;
use crate::config::{Config, Drain};
use crate::evidence::Proof;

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

/// Charge from proof alone, and the way up to Act.
///
/// The level follows from the proofs and the time, and from nothing else: the step
/// up to Act comes when the cooldown is over, whether or not somebody looks.
#[derive(Debug, Clone)]
pub(crate) struct Proven {
    clock: Clock,
    charge: Charge,
    /// When the last proof came, and the level then, before the step to Act.
    since: i64,
    level: Level,
    /// The last step up.
    up: i64,
}

impl Proven {
    pub(crate) fn new(now: Now) -> Proven {
        let clock = Clock::new(now);
        Proven {
            clock,
            charge: Charge::new(clock.t),
            since: clock.t,
            level: Level::Quiet,
            up: clock.t,
        }
    }

    /// Lets time pass, and does nothing else. Needed only for a clock that is put
    /// back when there is no proof for long.
    pub(crate) fn pass(&mut self, now: Now) {
        self.clock.go(now);
    }

    pub(crate) fn level<const N: usize>(&self, cfg: &Config<N>, now: Now) -> Level {
        self.level_at(cfg, self.clock.peek(now)).0
    }

    pub(crate) fn value<const N: usize>(&self, cfg: &Config<N>, now: Now) -> f64 {
        self.charge.value(&cfg.drain, self.clock.peek(now))
    }

    /// The level at `t`, which is not before `since`, and when the last step up was.
    fn level_at<const N: usize>(&self, cfg: &Config<N>, t: i64) -> (Level, i64) {
        let reaches = |t, threshold| self.charge.reaches(&cfg.drain, t, threshold);
        let (mut level, mut up) = (self.level, self.up);
        let step = self.since.max(up.saturating_add(cfg.cooldown));
        if level == Level::Watch && t >= step && reaches(step, cfg.set.act_on) {
            (level, up) = (Level::Act, step);
        }
        if level == Level::Act && !reaches(t, cfg.set.act_off) {
            level = Level::Watch;
        }
        if level == Level::Watch && !reaches(t, cfg.set.watch_off) {
            level = Level::Quiet;
        }
        (level, up)
    }

    pub(crate) fn add<const N: usize>(
        &mut self,
        cfg: &Config<N>,
        now: Now,
        age: i64,
        proof: Proof,
    ) {
        let t = self.clock.go(now);
        (self.level, self.up) = self.level_at(cfg, t);
        self.since = t;
        self.charge
            .add(&cfg.drain, t, age, proof.charge(), cfg.set.most);
        if self.level == Level::Quiet && self.charge.reaches(&cfg.drain, t, cfg.set.watch_on) {
            (self.level, self.up) = (Level::Watch, t);
        }
    }
}
