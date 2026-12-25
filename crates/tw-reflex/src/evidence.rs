//! Evidence, and what it can lead to.

use crate::votes::Channel;

/// Something that was noticed about a host. All of it charges the host, which leads
/// to Watch. How it was made says whether it has a vote on Act, too.
///
/// Before giving it a vote, ask: could somebody have made this in the host's name
/// *without ever receiving an answer*? A SYN, a UDP datagram, a ping, a touch or a
/// sweep of a decoy, a connection that nobody answered or that was refused: all
/// that is [`Evidence::watch`].
#[derive(Debug, Clone, Copy, PartialEq)]
#[must_use = "evidence counts only once it is given to HostReflex::event"]
pub struct Evidence {
    pub(crate) charge: f64,
    kind: Option<Kind>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Kind {
    Vote(Channel),
    PlantedLogin,
}

impl Evidence {
    pub const NONE: Evidence = Evidence {
        charge: 0.0,
        kind: None,
    };

    /// Whatever could have been forged, or is only unusual. A charge that is negative
    /// or not a number counts as nothing, here and below.
    pub fn watch(charge: f64) -> Evidence {
        Evidence::new(charge, None)
    }

    /// Something that a completed exchange proves. It is a vote of its channel if the
    /// charge reaches the limit in the settings.
    pub fn vote(channel: Channel, charge: f64) -> Evidence {
        Evidence::new(charge, Some(Kind::Vote(channel)))
    }

    /// A login at a decoy with a planted account name, over a completed exchange.
    /// Enough for Act alone, whatever its charge.
    pub fn planted_login(charge: f64) -> Evidence {
        Evidence::new(charge, Some(Kind::PlantedLogin))
    }

    fn new(charge: f64, kind: Option<Kind>) -> Evidence {
        let charge = usable(charge);
        Evidence { charge, kind }
    }

    pub fn charge(&self) -> f64 {
        self.charge
    }

    pub(crate) fn proof(&self) -> Option<Proof> {
        let charge = self.charge;
        self.kind.map(|kind| Proof { kind, charge })
    }
}

/// What the vote on Act takes, and nothing else. Only evidence that was made as such
/// has it; samples have no way to it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Proof {
    kind: Kind,
    charge: f64,
}

impl Proof {
    pub(crate) fn kind(&self) -> Kind {
        self.kind
    }

    pub(crate) fn charge(&self) -> f64 {
        self.charge
    }
}

pub(crate) fn usable(x: f64) -> f64 {
    if x.is_finite() { x.max(0.0) } else { 0.0 }
}
