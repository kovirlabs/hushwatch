//! The reflex of one host.

use crate::Now;
use crate::config::Config;
use crate::evidence::Evidence;
use crate::samples::Samples;
use crate::track::{Heat, Level};
use crate::votes::{Ballot, Votes};
use std::sync::Arc;

/// A change of level.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Transition {
    pub at: Now,
    pub from: Level,
    pub to: Level,
    /// The charge at that time, which leads to Watch,
    pub charge: f64,
    /// and the votes that stand, which lead to Act.
    pub votes: Votes,
}

/// Events whose time was further than `max_age` from the clock. They counted all
/// the same. If these grow, a clock is wrong somewhere.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OddTimes {
    pub ahead: u64,
    pub old: u64,
}

/// Two things that know nothing of each other: `any` adds up all there is and ends at
/// Watch, and `ballot` has the votes that lead to Act (see [`Votes`]). The level is
/// the higher of the two. The ballot takes nothing but proof, and `tick` tells it the
/// time only, so it does exactly what it would without samples and without evidence
/// that has no vote.
#[derive(Debug, Clone)]
pub struct HostReflex<const N: usize> {
    cfg: Arc<Config<N>>,
    samples: Samples<N>,
    ballot: Ballot,
    any: Heat,
    told: Level,
    odd_times: OddTimes,
}

impl<const N: usize> HostReflex<N> {
    pub fn new(cfg: Arc<Config<N>>, now: Now) -> Self {
        HostReflex {
            cfg,
            samples: Samples::new(now),
            ballot: Ballot::new(now),
            any: Heat::new(now),
            told: Level::Quiet,
            odd_times: OddTimes::default(),
        }
    }

    /// The level now. It changes without any event, so it depends on the time.
    pub fn level(&self, now: Now) -> Level {
        if self.votes(now).act() {
            Level::Act
        } else if self.any.watched(&self.cfg, now) {
            Level::Watch
        } else {
            Level::Quiet
        }
    }

    /// The votes that stand now.
    pub fn votes(&self, now: Now) -> Votes {
        self.ballot.standing(&self.cfg, now)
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
        // Without a vote not even its clock moves.
        if let Some(proof) = e.proof() {
            self.ballot.cast(&self.cfg, now, age, proof);
        }
        if e.charge > 0.0 {
            self.any.add(&self.cfg, now, age, e.charge);
        }
        self.tell(now)
    }

    /// The samples of one interval, which lead to Watch at most. To be called for
    /// quiet ones too, or silence is not seen.
    pub fn tick(&mut self, now: Now, x: [f64; N]) -> Option<Transition> {
        self.ballot.pass(now);
        let hold = self.votes(now).act();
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
            votes: self.votes(now),
        })
    }
}
