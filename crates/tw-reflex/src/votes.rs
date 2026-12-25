//! What leads to Act: a vote of independent channels.

use crate::Now;
use crate::config::Config;
use crate::evidence::{Kind, Proof};
use crate::track::Clock;

/// Ways to find something out that do not depend on each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    /// A service of a decoy was used, and the source received the answers.
    Decoy,
    /// A known attack in a completed connection. All that look for them in the same
    /// packets are this one channel.
    Signature,
    /// A device or server reports what happened on itself.
    Log,
}

/// The votes that stand at one time.
///
/// **Act** is when two different channels have one, or a planted login has. Two of
/// the same channel are one vote. Each stands for `vote_holds` after the latest event
/// that gave it, and **Act ends when that is no longer so**: when only one channel has
/// a vote left, and no planted login stands. More events only move that moment on,
/// and once it is over it takes a new vote: it does not flap.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Votes {
    pub decoy: bool,
    pub signature: bool,
    pub log: bool,
    /// The exception, enough alone: a login at a decoy with a planted account name.
    pub planted_login: bool,
}

impl Votes {
    pub fn act(self) -> bool {
        let channels = [self.decoy, self.signature, self.log];
        self.planted_login || channels.iter().filter(|v| **v).count() >= 2
    }
}

/// The latest time of each vote. It takes nothing but [`Proof`].
#[derive(Debug, Clone)]
pub(crate) struct Ballot {
    clock: Clock,
    decoy: Option<i64>,
    signature: Option<i64>,
    log: Option<i64>,
    planted_login: Option<i64>,
}

impl Ballot {
    pub(crate) fn new(now: Now) -> Ballot {
        Ballot {
            clock: Clock::new(now),
            decoy: None,
            signature: None,
            log: None,
            planted_login: None,
        }
    }

    /// Lets time pass, and does nothing else. Needed only for a clock that is put
    /// back when there is no vote for long.
    pub(crate) fn pass(&mut self, now: Now) {
        self.clock.go(now);
    }

    pub(crate) fn cast<const N: usize>(
        &mut self,
        cfg: &Config<N>,
        now: Now,
        age: i64,
        proof: Proof,
    ) {
        let set = &cfg.set;
        let (vote, from) = match proof.kind() {
            Kind::Vote(Channel::Decoy) => (&mut self.decoy, set.decoy_from),
            Kind::Vote(Channel::Signature) => (&mut self.signature, set.signature_from),
            Kind::Vote(Channel::Log) => (&mut self.log, set.log_from),
            Kind::PlantedLogin => (&mut self.planted_login, 0.0),
        };
        if proof.charge() >= from {
            let at = self.clock.go(now).saturating_sub(age);
            *vote = (*vote).max(Some(at));
        }
    }

    pub(crate) fn standing<const N: usize>(&self, cfg: &Config<N>, now: Now) -> Votes {
        let t = self.clock.peek(now);
        let stands =
            |vote: Option<i64>| vote.is_some_and(|at| t.saturating_sub(at) < cfg.vote_holds);
        Votes {
            decoy: stands(self.decoy),
            signature: stands(self.signature),
            log: stands(self.log),
            planted_login: stands(self.planted_login),
        }
    }
}
