//! Evidence, and what it rests on.

/// What a piece of evidence rests on. The question to ask is: could somebody have
/// made this in the host's name *without ever receiving an answer*?
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Basis {
    /// Yes. A SYN, a UDP datagram, a ping, a touch or a sweep of a decoy, a
    /// connection nobody answered or that was refused, silence. Never leads to Act.
    OneWay,
    /// No. The source had to receive our answers to get this far: a login
    /// attempt over TCP, the use of a planted name in one.
    Exchange,
}

/// Charge for a host. There is no way to make one without saying its [`Basis`].
#[derive(Debug, Clone, Copy, PartialEq)]
#[must_use = "evidence counts only once it is given to HostReflex::event"]
pub struct Evidence {
    /// Counts toward Watch.
    pub(crate) any: f64,
    /// Counts toward Act.
    pub(crate) proven: f64,
}

impl Evidence {
    pub const NONE: Evidence = Evidence {
        any: 0.0,
        proven: 0.0,
    };

    /// Evidence that could have been forged. What is negative or not a number
    /// counts as nothing.
    pub fn one_way(charge: f64) -> Evidence {
        Evidence::new(charge, Basis::OneWay)
    }

    /// Evidence from a completed exchange.
    pub fn exchange(charge: f64) -> Evidence {
        Evidence::new(charge, Basis::Exchange)
    }

    pub fn new(charge: f64, basis: Basis) -> Evidence {
        let any = usable(charge);
        let proven = match basis {
            Basis::OneWay => 0.0,
            Basis::Exchange => any,
        };
        Evidence { any, proven }
    }

    /// What counts toward Watch.
    pub fn charge(&self) -> f64 {
        self.any
    }

    /// What counts toward Act.
    pub fn proven(&self) -> f64 {
        self.proven
    }

    pub(crate) fn proof(&self) -> Option<Proof> {
        (self.proven > 0.0).then_some(Proof(self.proven))
    }
}

/// Charge from a completed exchange. Only evidence has it, so nothing else can
/// lead to Act.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Proof(f64);

impl Proof {
    pub(crate) fn charge(self) -> f64 {
        self.0
    }
}

pub(crate) fn usable(x: f64) -> f64 {
    if x.is_finite() { x.max(0.0) } else { 0.0 }
}
