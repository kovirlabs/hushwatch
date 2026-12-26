//! What leads to Act: votes of independent channels.

use crate::Now;
use crate::clock::{Clock, Span};
use crate::config::Config;

/// Ways to find something out that do not depend on each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Channel {
    /// A service of a decoy was used, and the source received the answers.
    Decoy,
    /// A known attack in a completed connection. All that look for them in the same
    /// packets are this one channel.
    Signature,
    /// A device or server reports what happened on itself.
    Log,
}

impl Channel {
    pub const ALL: [Channel; 3] = [Channel::Decoy, Channel::Signature, Channel::Log];

    pub fn name(self) -> &'static str {
        match self {
            Channel::Decoy => "decoy",
            Channel::Signature => "signature",
            Channel::Log => "log",
        }
    }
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
        let two = match (self.decoy, self.signature, self.log) {
            (true, true, _) | (true, _, true) | (_, true, true) => true,
            (_, _, _) => false,
        };
        self.planted_login || two
    }

    pub fn any(self) -> bool {
        self != Votes::default()
    }
}

/// What [`Ballot`] takes, and nothing else. A sign cannot be made into one.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Proof {
    Vote(Channel),
    PlantedLogin,
}

/// Each vote, and for how long. It has a clock of its own, which signs do not move.
#[derive(Debug, Clone)]
pub(crate) struct Ballot {
    clock: Clock,
    channels: [Option<Span>; 3],
    planted_login: Option<Span>,
}

impl Ballot {
    pub(crate) fn new(now: Now) -> Ballot {
        Ballot {
            clock: Clock::new(now),
            channels: [None; 3],
            planted_login: None,
        }
    }

    /// Lets time pass, and does nothing else.
    pub(crate) fn pass(&mut self, now: Now) -> i64 {
        self.clock.go(now)
    }

    pub(crate) fn place(&mut self, p: Proof) -> &mut Option<Span> {
        match p {
            Proof::Vote(c) => &mut self.channels[c as usize],
            Proof::PlantedLogin => &mut self.planted_login,
        }
    }

    pub(crate) fn cast(&mut self, cfg: &Config, now: Now, age: i64, p: Proof) {
        let t = self.clock.go(now);
        Span::seen(self.place(p), t, t.saturating_sub(age), cfg.set.vote_holds);
    }

    pub(crate) fn standing(&self, cfg: &Config, now: Now) -> Votes {
        let on = |p| self.span(cfg, now, p).is_some();
        Votes {
            decoy: on(Proof::Vote(Channel::Decoy)),
            signature: on(Proof::Vote(Channel::Signature)),
            log: on(Proof::Vote(Channel::Log)),
            planted_login: on(Proof::PlantedLogin),
        }
    }

    /// The time by its own clock, and for how long it stands, if it does.
    pub(crate) fn span(&self, cfg: &Config, now: Now, p: Proof) -> Option<(i64, Span)> {
        let t = self.clock.peek(now);
        let s = match p {
            Proof::Vote(c) => self.channels[c as usize],
            Proof::PlantedLogin => self.planted_login,
        };
        s.filter(|s| s.stands(t, cfg.set.vote_holds))
            .map(|s| (t, s))
    }
}
