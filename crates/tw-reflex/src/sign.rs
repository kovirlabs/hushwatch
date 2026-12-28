//! The things that can stand on a host, by name.

use crate::votes::Channel;

macro_rules! signs {
    ($($(#[$doc:meta])* $sign:ident $name:literal $strength:ident,)*) => {
        /// Something that was noticed about a host and proves nothing: it could have been
        /// sent in another's name, or is only unusual. It leads to Watch at most.
        ///
        /// The names are a fixed list, so what is kept of a host has a fixed size.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum Sign {
            $($(#[$doc])* $sign,)*
        }

        impl Sign {
            pub const ALL: [Sign; [$(Sign::$sign),*].len()] = [$(Sign::$sign),*];

            pub fn name(self) -> &'static str {
                match self {
                    $(Sign::$sign => $name,)*
                }
            }

            /// How strong it is unless the settings say otherwise.
            pub(crate) fn usual(self) -> Strength {
                match self {
                    $(Sign::$sign => Strength::$strength,)*
                }
            }
        }
    };
}

signs! {
    /// One host asked many others.
    HostSweep "host_sweep" Strong,
    /// One host asked many ports of another.
    PortSweep "port_sweep" Strong,
    /// Packets to a decoy, however many, that needed no answer.
    DecoyTouched "decoy_touched" Strong,
    /// Failed logins to many accounts, by whatever tells of them.
    Spraying "spraying" Strong,
    /// A canary was touched.
    Canary "canary" Strong,
    /// A device is back after a long absence.
    DeviceReturned "device_returned" Strong,
    /// Two devices claim the same address, or one passes on the traffic of others.
    DeviceConflict "device_conflict" Strong,
    /// Any signatures or marks on a list without a vote: which, how bad and how many makes no
    /// difference.
    SignatureSeen "signature_seen" Weak,
    /// Failed logins to one account from many places.
    Stuffing "stuffing" Weak,
    /// Events that came too late to be judged.
    LateEvents "late_events" Weak,
    NewDevice "new_device" Weak,
    NewContact "new_contact" Weak,
    NewService "new_service" Weak,
    NewDestination "new_destination" Weak,
    /// It calls somebody at regular times.
    RegularContact "regular_contact" Weak,
    /// It sends out a little more every week.
    SlowUpload "slow_upload" Weak,
    /// It is no longer what it was when its habits were locked.
    HabitChanged "habit_changed" Weak,
    /// Something that was always there is missing.
    Absence "absence" Weak,
}

impl Sign {
    pub fn from_name(name: &str) -> Option<Sign> {
        Sign::ALL.into_iter().find(|s| s.name() == name)
    }
}

/// How much one sign says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Strength {
    /// Watch alone.
    Strong,
    /// Watch together with a different one.
    Weak,
}

/// Something that was found out about a host.
///
/// Before giving it a vote, ask: could somebody have made this in the host's name
/// *without ever receiving an answer*? A SYN, a UDP datagram, a ping, a touch or a
/// sweep of a decoy, a connection that nobody answered or that was refused: all
/// that is a [`Sign`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Evidence {
    Sign(Sign),
    /// Something that a completed exchange proves.
    Vote(Channel),
    /// A login at a decoy with a planted account name, over a completed exchange.
    /// Enough for Act alone.
    PlantedLogin,
}

impl Evidence {
    pub fn all() -> impl Iterator<Item = Evidence> {
        let votes = Channel::ALL.into_iter().map(Evidence::Vote);
        (votes.chain([Evidence::PlantedLogin])).chain(Sign::ALL.into_iter().map(Evidence::Sign))
    }

    /// Different for each.
    pub fn name(self) -> &'static str {
        match self {
            Evidence::Sign(s) => s.name(),
            Evidence::Vote(c) => c.name(),
            Evidence::PlantedLogin => "planted_login",
        }
    }

    pub fn from_name(name: &str) -> Option<Evidence> {
        Evidence::all().find(|e| e.name() == name)
    }

    /// Whether it counts towards Act.
    pub fn votes(self) -> bool {
        !matches!(self, Evidence::Sign(_))
    }
}
