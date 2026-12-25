//! Reflex: evidence about a host becomes charge, charge drains within minutes,
//! and its height says whether the host is [`Level::Quiet`], worth a
//! [`Level::Watch`], or at [`Level::Act`]. Nothing here acts.
//!
//! A pure state machine: no input or output, no clock, no dependencies. The same
//! calls give the same answers.
//!
//! **What can be forged.** Whoever is on the network can send packets in
//! another's name. So all evidence says what it rests on ([`Basis`]). What needs
//! no answer from its source may raise a host to Watch and never to Act, however
//! much of it there is. Neither may unusual traffic ([`HostReflex::tick`]). Act looks
//! at completed exchanges alone, which are reported as events
//! ([`HostReflex::event`]): nothing else can bring Act about, nor hasten, delay or
//! end it.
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

pub use config::{BadSetting, Config, Settings};
pub use detect::{Baseline, Cusum};
pub use evidence::{Basis, Evidence};
pub use host::{HostReflex, OddTimes, Transition};
pub use pending::{Counters, FirstPacket, How, Opened, Pending, Settled, Weights};
pub use track::Level;

/// Microseconds in a second. All times here are in microseconds, as in `tw-event`.
pub const SECOND: i64 = 1_000_000;

/// The time by the clock of this machine, in microseconds. A type of its own, so
/// that nobody passes the time out of an event by mistake. When reading old logs:
/// when the line was written, in the order of the lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Now(pub i64);
