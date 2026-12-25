//! Reflex: whether a host is [`Level::Quiet`], worth a [`Level::Watch`], or at
//! [`Level::Act`]. Nothing here acts.
//!
//! **What leads to Watch.** Everything. Evidence becomes charge, charge drains within
//! minutes, and its height decides.
//!
//! A pure state machine: no input or output, no clock, no dependencies. The same
//! calls give the same answers.
//!
//! **What leads to Act.** A vote: two independent channels
//! ([`Channel`]) have proven something, or somebody logged in at a decoy with a
//! planted account name. [`Votes`] says when it begins and ends. Unusual traffic
//! ([`HostReflex::tick`]) and whatever could be sent in another's name have no vote,
//! however much of it there is, and can neither hasten, delay nor end Act.
//!
//! **What time it is** the caller says, from the machine's clock ([`Now`]). The
//! time in an event only tells how old the event is, within limits. No event
//! moves the time on, for its host or for anyone.
//!
//! The README says where these two promises end.
#![forbid(unsafe_code)]

mod config;
mod detect;
mod evidence;
mod host;
mod pending;
mod samples;
mod track;
mod votes;

pub use config::{BadSetting, Config, Settings};
pub use detect::{Baseline, Cusum};
pub use evidence::Evidence;
pub use host::{HostReflex, OddTimes, Transition};
pub use pending::{Counters, FirstPacket, How, Opened, Pending, Settled, Weights};
pub use track::Level;
pub use votes::{Channel, Votes};

/// Microseconds in a second. All times here are in microseconds, as in `tw-event`.
pub const SECOND: i64 = 1_000_000;

/// The time by the clock of this machine, in microseconds. A type of its own, so
/// that nobody passes the time out of an event by mistake. When reading old logs:
/// when the line was written, in the order of the lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Now(pub i64);
