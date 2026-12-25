//! The reflex of one host.

use crate::Now;
use crate::clock::{Clock, Span};
use crate::config::Config;
use crate::sign::{Evidence, Sign, Strength};
use crate::votes::{Ballot, Proof, Votes};
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Quiet,
    Watch,
    Act,
}

/// A change of level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Transition {
    pub at: Now,
    pub from: Level,
    pub to: Level,
    /// The votes that stand, which lead to Act.
    pub votes: Votes,
}

/// Something that stands on a host, in the time of this machine's clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Standing {
    pub what: Evidence,
    /// When it was first seen, without a gap longer than its hold,
    pub since: i64,
    /// when last,
    pub last: i64,
    /// and when it ends if it is not seen again.
    pub until: i64,
}

/// Events whose time was further than `max_age` from the clock. They counted all
/// the same. If these grow, a clock is wrong somewhere.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OddTimes {
    pub ahead: u64,
    pub old: u64,
}

/// Two things that know nothing of each other: `signs` lead to Watch at most, and
/// `ballot` has the votes, which lead to Act (see [`Votes`]). The ballot takes nothing
/// but proof, so it does exactly what it would without any signs.
#[derive(Debug, Clone)]
pub struct HostReflex {
    cfg: Arc<Config>,
    ballot: Ballot,
    clock: Clock,
    signs: [Option<Span>; Sign::ALL.len()],
    told: Level,
    odd_times: OddTimes,
}

impl HostReflex {
    pub fn new(cfg: Arc<Config>, now: Now) -> HostReflex {
        HostReflex {
            cfg,
            ballot: Ballot::new(now),
            clock: Clock::new(now),
            signs: [None; Sign::ALL.len()],
            told: Level::Quiet,
            odd_times: OddTimes::default(),
        }
    }

    /// Goes on after a restart with what [`HostReflex::standing`] gave before it. How
    /// long each stands is up to the settings of now. The level it has then is no news.
    pub fn resume(cfg: Arc<Config>, now: Now, all: &[Standing]) -> HostReflex {
        let mut h = HostReflex::new(cfg, now);
        for s in all {
            // The clock may have been put back since then.
            let last = now.0.saturating_sub(s.last).max(0);
            let since = now.0.saturating_sub(s.since).max(last);
            let (t, place) = match h.proof(s.what) {
                Ok(p) => (h.ballot.pass(now), h.ballot.place(p)),
                Err(s) => (h.clock.go(now), &mut h.signs[s as usize]),
            };
            *place = Some(Span {
                since: t.saturating_sub(since),
                last: t.saturating_sub(last),
            });
        }
        h.told = h.level(now);
        h
    }

    fn proof(&self, e: Evidence) -> Result<Proof, Sign> {
        match e {
            Evidence::Vote(c) => Ok(Proof::Vote(c)),
            Evidence::PlantedLogin => Ok(Proof::PlantedLogin),
            Evidence::Sign(s) => Err(s),
        }
    }

    /// The level now. It falls by itself, so it depends on the time, and to ask is
    /// enough.
    pub fn level(&self, now: Now) -> Level {
        let votes = self.votes(now);
        let mut weak = false;
        let mut watch = votes.any();
        for s in Sign::ALL {
            if self.sign(now, s).is_some() {
                let strong = self.cfg.set.strength(s) == Strength::Strong;
                // The second weak one is a different one: each has one place.
                watch |= strong || weak;
                weak = true;
            }
        }
        match (votes.act(), watch) {
            (true, _) => Level::Act,
            (false, true) => Level::Watch,
            (false, false) => Level::Quiet,
        }
    }

    fn sign(&self, now: Now, s: Sign) -> Option<(i64, Span)> {
        let t = self.clock.peek(now);
        let hold = self.cfg.set.hold(s);
        let span = self.signs[s as usize].filter(|x| x.stands(t, hold));
        span.map(|x| (t, x))
    }

    /// The votes that stand now.
    pub fn votes(&self, now: Now) -> Votes {
        self.ballot.standing(&self.cfg, now)
    }

    /// All that stands now, votes first: why the level is what it is.
    pub fn standing(&self, now: Now) -> Vec<Standing> {
        let one = |what| {
            let ((t, s), hold) = match self.proof(what) {
                Ok(p) => (
                    self.ballot.span(&self.cfg, now, p)?,
                    self.cfg.set.vote_holds,
                ),
                Err(s) => (self.sign(now, s)?, self.cfg.set.hold(s)),
            };
            let by_clock = |x: i64| now.0.saturating_sub(t.saturating_sub(x));
            Some(Standing {
                what,
                since: by_clock(s.since),
                last: by_clock(s.last),
                until: by_clock(s.last).saturating_add(hold),
            })
        };
        Evidence::all().filter_map(one).collect()
    }

    pub fn odd_times(&self) -> OddTimes {
        self.odd_times
    }

    /// Something happened. `at` is the time in the event, which may be wrong: ahead
    /// of the clock it counts as now, and long ago as `max_age` ago.
    pub fn event(&mut self, now: Now, at: i64, e: Evidence) -> Option<Transition> {
        let most = self.cfg.set.max_age;
        let age = now.0.saturating_sub(at);
        if age > most {
            self.odd_times.old += 1;
        } else if age < -most {
            self.odd_times.ahead += 1;
        }
        let age = age.clamp(0, most);
        match self.proof(e) {
            Ok(p) => self.ballot.cast(&self.cfg, now, age, p),
            // Not even the clock of the ballot moves.
            Err(s) => {
                let t = self.clock.go(now);
                let hold = self.cfg.set.hold(s);
                let place = &mut self.signs[s as usize];
                Span::seen(place, t, t.saturating_sub(age), hold);
            }
        }
        self.tell(now)
    }

    /// Lets time pass, and tells if the level fell meanwhile. The level is right
    /// without it. It is needed now and then only for a clock that may be put back:
    /// what stands then ends by the time that has passed.
    pub fn look(&mut self, now: Now) -> Option<Transition> {
        self.ballot.pass(now);
        self.clock.go(now);
        self.tell(now)
    }

    fn tell(&mut self, now: Now) -> Option<Transition> {
        let to = self.level(now);
        let from = std::mem::replace(&mut self.told, to);
        (from != to).then(|| Transition {
            at: now,
            from,
            to,
            votes: self.votes(now),
        })
    }
}
