//! Settings.

use crate::SECOND;
use crate::sign::{Sign, Strength};

const HOUR: i64 = 3600 * SECOND;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// How long a vote stands after the latest event that gave it.
    pub vote_holds: i64,
    /// An event that is older than this counts as this old.
    pub max_age: i64,
    signs: [(Strength, i64); Sign::ALL.len()],
}

impl Default for Settings {
    /// Votes and a device that is back stand for a day, all other signs for an hour.
    fn default() -> Settings {
        let hold = |s| match s {
            Sign::DeviceReturned => 24 * HOUR,
            _ => HOUR,
        };
        Settings {
            vote_holds: 24 * HOUR,
            max_age: 300 * SECOND,
            signs: Sign::ALL.map(|s| (s.usual(), hold(s))),
        }
    }
}

impl Settings {
    pub fn strength(&self, s: Sign) -> Strength {
        self.signs[s as usize].0
    }

    /// How long a sign stands after it was last seen.
    pub fn hold(&self, s: Sign) -> i64 {
        self.signs[s as usize].1
    }

    pub fn set_strength(&mut self, s: Sign, to: Strength) {
        self.signs[s as usize].0 = to;
    }

    pub fn set_hold(&mut self, s: Sign, to: i64) {
        self.signs[s as usize].1 = to;
    }
}

/// Settings that were checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub(crate) set: Settings,
}

/// The name of the setting that cannot work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadSetting(pub &'static str);

impl std::fmt::Display for BadSetting {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{} is out of range", self.0)
    }
}

impl std::error::Error for BadSetting {}

impl Config {
    /// Everything has to stand for longer than an event may be late, or a late one
    /// would be over when it is told. A year is the most.
    pub fn new(set: Settings) -> Result<Config, BadSetting> {
        if !(0..=HOUR).contains(&set.max_age) {
            return Err(BadSetting("max_age"));
        }
        let good = |hold: i64| hold > set.max_age && hold <= 365 * 24 * HOUR;
        if !good(set.vote_holds) {
            return Err(BadSetting("vote_holds"));
        }
        match Sign::ALL.into_iter().find(|s| !good(set.hold(*s))) {
            Some(s) => Err(BadSetting(s.name())),
            None => Ok(Config { set }),
        }
    }
}
