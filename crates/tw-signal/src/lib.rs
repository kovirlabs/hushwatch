//! Behaviour as series over time (S1): how often a device, an account or a pair
//! of devices did something, by hour and by minute, when exactly a pair spoke,
//! and what is usual for an hour of the week. And what of the usual is missing
//! (S2), or who sends more than before, day after day (S3): see [`Watcher`].
//! And who no longer takes part in the ordinary noise (S5): see [`QuietDevices`].
//! And whether a device is still what it was when its habits were locked (S8): see
//! [`Memory`].
//!
//! **A day stands by itself.** All that is kept belongs to the day (UTC) in
//! which it happened, by the time in the event. Each day has a file of its own,
//! written in one step together with the number of the last line of each input
//! that was counted in it. So a line that is read again, at any time and after
//! any crash, is counted once; a late event goes into its own day; and a file
//! that is lost makes one day unknown and no other.
//!
//! **Any order.** What a day keeps does not depend on the order in which events
//! come: sums, sets of bits, and the latest so many times. What is dropped for
//! its age depends only on the latest event, and never on one ahead of this
//! machine's clock: no event tells what time it is. Baselines are not kept at all but
//! worked out from the series when they are asked for. The one exception is a
//! day with more entities than places: which of the *new* ones have a place then
//! depends on who came first.
//!
//! **Room.** Places are given out anew each day, to those first that were there
//! on the most days before. So a flood of invented ones only competes with other
//! new ones. Whatever found no place is counted, and [`Store::hours`] tells
//! "nothing happened" from "that day it may have found no place".
//!
//! **Unknown is not zero.** Every line shows that its source was working at that
//! time. A stretch without any line of a source that is longer than the source
//! is ever silent is unknown.
//!
//! **Guests** are not followed. Who is one is decided where the record of devices
//! decides it ([`tw_device::Guests`]). If guests are named later, what was
//! written about them goes at the next start.
//!
//! **Hours of the week** are those of a time zone in the settings, so a habit
//! stays in its place when the clocks change. What is stored is in UTC.

#![forbid(unsafe_code)]

mod absence;
mod baseline;
mod book;
mod day;
mod facts;
mod fade;
mod follow;
mod growth;
mod habit;
mod job;
mod key;
mod list;
mod memory;
mod quiet;
mod range;
mod slow;
mod store;
mod told;

pub use absence::Settings as Absence;
pub use baseline::{Baseline, Level, SLOTS, slot};
pub use book::Book;
pub use key::{Feature, Key, Kind};
pub use list::list;
pub use memory::Settings as Habits;
pub use memory::{Changes, Hours, Memory, habits};
#[doc(hidden)]
pub use memory::{Counts, moving};
pub use quiet::Settings as QuietDevices;
pub use quiet::{Share, shares};
pub use slow::Settings as Slow;
#[doc(hidden)]
pub use slow::scores;
pub use store::{Series, Store};
pub use told::{Handed, Watcher, absent};

use ipnet::IpNet;
use serde::Deserialize;
use tw_device::Guests;
use tw_event::Source;

pub(crate) const SECOND: i64 = 1_000_000;
pub(crate) const MINUTE: i64 = 60 * SECOND;
pub(crate) const HOUR: i64 = 60 * MINUTE;
pub(crate) const DAY: i64 = 24 * HOUR;

/// Places for kinds of events; sources write a dozen or two.
const STREAMS: usize = 100;

/// The settings, `[series]` in the engine's configuration. `time_zone` and
/// `burn_in_days` only matter for reading, and can be changed at any time.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Settings {
    /// Off unless switched on: the series tell who did something when, and whether
    /// that is wanted is for the people it is about to say.
    pub enabled: bool,
    /// Which tool's connections and lookups are counted. Only one, because two
    /// see the same ones.
    pub network_from: Tool,
    /// Which tool's TLS fingerprints (JA4) are counted.
    pub fingerprints_from: Tool,
    /// How long counts by hour are kept.
    pub days: u32,
    /// How long pairs of addresses are kept, with the times of their contacts.
    pub pair_days: u32,
    /// How long counts by minute are kept.
    pub minute_days: u32,
    /// What is counted by minute too.
    pub minutes: Vec<Feature>,
    /// The latest times kept of a pair for each day.
    pub times: usize,
    /// Places for each day: devices, accounts, agents, fingerprints ...
    pub hosts: usize,
    pub accounts: usize,
    pub agents: usize,
    pub fingerprints: usize,
    /// ... pairs of a device and an address it asked, of which one device gets a
    /// quarter ...
    pub pairs: usize,
    /// ... and where an account or a fingerprint was seen, the same.
    pub traces: usize,
    /// Networks that are left out, in addition to those of guests, which are named
    /// in the settings of the record of devices.
    pub ignore: Vec<IpNet>,
    /// Time zone of the hours of the week, such as `Europe/Berlin`.
    pub time_zone: String,
    /// A baseline counts as settled after so many days that are known.
    pub burn_in_days: u32,
    /// What is noted for the rules about devices that do not take part. They have a
    /// section of their own in the engine's configuration, `[quiet_devices]`.
    #[serde(skip)]
    pub quiet: QuietDevices,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tool {
    Zeek,
    Suricata,
}

impl Tool {
    pub fn source(self) -> Source {
        match self {
            Tool::Zeek => Source::Zeek,
            Tool::Suricata => Source::Suricata,
        }
    }
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            enabled: false,
            network_from: Tool::Zeek,
            fingerprints_from: Tool::Suricata,
            days: 90,
            pair_days: 30,
            minute_days: 7,
            minutes: vec![Feature::Connections, Feature::Queries, Feature::Events],
            times: 64,
            hosts: 500,
            accounts: 200,
            agents: 100,
            fingerprints: 200,
            pairs: 4000,
            traces: 1000,
            ignore: vec![],
            time_zone: "UTC".into(),
            burn_in_days: 14,
            quiet: QuietDevices::default(),
        }
    }
}

impl Settings {
    pub fn check(&self) -> Result<(), String> {
        let days = self.days as usize;
        for (name, n, lo, hi) in [
            ("days", days, 1, 366),
            ("pair_days", self.pair_days as usize, 1, days),
            ("minute_days", self.minute_days as usize, 0, days),
            ("times", self.times, 2, 1440),
            ("hosts", self.hosts, 4, 10_000),
            ("accounts", self.accounts, 4, 10_000),
            ("agents", self.agents, 4, 10_000),
            ("fingerprints", self.fingerprints, 4, 10_000),
            ("pairs", self.pairs, 4, 100_000),
            ("traces", self.traces, 4, 100_000),
            ("burn_in_days", self.burn_in_days as usize, 1, days),
        ] {
            if !(lo..=hi).contains(&n) {
                return Err(format!("{name} must be {lo} to {hi}"));
            }
        }
        self.zone().map(|_| ())
    }

    /// The time zone, from the tables that come with the program.
    pub fn zone(&self) -> Result<jiff::tz::TimeZone, String> {
        jiff::tz::TimeZone::get(&self.time_zone).map_err(|e| format!("time_zone: {e}"))
    }

    pub(crate) fn places(&self, k: Kind) -> usize {
        match k {
            Kind::Host => self.hosts,
            Kind::Account => self.accounts,
            Kind::Agent => self.agents,
            Kind::Fingerprint => self.fingerprints,
            Kind::Pair => self.pairs,
            Kind::AccountAt | Kind::FingerprintAt => self.traces,
            // They are named in the configuration.
            Kind::Sensor => usize::MAX,
            Kind::Stream => STREAMS,
        }
    }
}

/// A source of lines, as the configuration names it.
#[derive(Clone, Debug, PartialEq)]
pub struct Witness {
    pub name: String,
    /// The tools that write under this name.
    pub tools: Vec<Source>,
    /// If nothing comes for longer than this, it is not quiet but stopped.
    pub silent_secs: u64,
}

/// What the series need to know of the rest of the configuration.
#[derive(Clone, Debug, Default)]
pub struct Site {
    /// Networks that count as inside.
    pub internal: Vec<IpNet>,
    /// Who is a guest, by the settings of the record of devices.
    pub guests: Guests,
    /// Wazuh rule groups that mean one failed sign-in.
    pub failed_sign_in_groups: Vec<String>,
    pub witnesses: Vec<Witness>,
}
