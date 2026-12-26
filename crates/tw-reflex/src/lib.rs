//! Reflex: whether a host is [`Level::Quiet`], worth a [`Level::Watch`], or at
//! [`Level::Act`]. Nothing here acts.
//!
//! **What there is on a host** is a set of named things, each of which stands for a
//! fixed time after it was last seen: a [`Sign`], a vote of a [`Channel`], or a planted
//! login. Seen again, it stands longer. It never counts for more, so one thing cannot be
//! made to count twice, and what led to a level can be listed.
//!
//! **A table says what they lead to:**
//!
//! | What stands | Level |
//! | --- | --- |
//! | votes of two different channels, or a planted login | Act |
//! | one vote, or one strong sign, or two different weak signs | Watch |
//! | anything less | Quiet |
//!
//! Signs, which anybody could forge, are not in the first row: they can neither
//! hasten, delay nor end Act. Which signs are strong is in the [`Settings`].
//!
//! A pure state machine: no input or output, no clock, no dependencies. The same
//! calls give the same answers.
//!
//! **What time it is** the caller says, from the machine's clock ([`Now`]). The
//! time in an event only tells how old the event is, within limits. No event
//! moves the time on, for its host or for anyone.
#![forbid(unsafe_code)]

mod clock;
mod config;
mod host;
mod sign;
mod votes;

pub use config::{BadSetting, Config, Settings};
pub use host::{HostReflex, Level, OddTimes, Standing, Transition};
pub use sign::{Evidence, Sign, Strength};
pub use votes::{Channel, Votes};

/// Microseconds in a second. All times here are in microseconds, as in `tw-event`.
pub const SECOND: i64 = 1_000_000;

/// The time by the clock of this machine, in microseconds. A type of its own, so
/// that nobody passes the time out of an event by mistake. When reading old logs:
/// when the line was written, in the order of the lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Now(pub i64);
