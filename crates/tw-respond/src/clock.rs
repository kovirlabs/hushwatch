//! Time that a jumping clock cannot stretch or cut short.
//!
//! While the machine runs, the seconds since its start are used: nobody can
//! set them, and they are the same for every program. The time of day is only
//! needed for how long the machine was off. What it says then is taken as at
//! least the time since the start, so that a block runs out even if the clock
//! stands in the past for ever. If the clock is ahead after a restart, a block
//! ends too early, which is the harmless side.

use crate::platform;
use serde::{Deserialize, Serialize};

/// A moment, by both clocks.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stamp {
    /// Seconds since 1970, as the machine believes.
    pub wall: i64,
    /// Which start of the machine.
    pub boot: String,
    /// Seconds since that start.
    pub up: i64,
}

impl Stamp {
    /// Seconds from here to `now`; never negative.
    pub fn until(&self, now: &Stamp) -> i64 {
        if self.boot == now.boot && !now.boot.is_empty() {
            return now.up.saturating_sub(self.up).max(0);
        }
        now.wall.saturating_sub(self.wall).max(now.up).max(0)
    }

    /// How far the time of day is from the time since the start.
    pub fn offset(&self) -> i64 {
        self.wall.saturating_sub(self.up)
    }
}

pub trait Clock: Send + Sync {
    fn now(&self) -> Stamp;
}

pub struct System;

impl Clock for System {
    fn now(&self) -> Stamp {
        Stamp {
            wall: jiff::Timestamp::now().as_second(),
            boot: platform::boot(),
            up: platform::uptime(),
        }
    }
}

/// `2026-12-25T01:02:03Z`
pub fn shown(wall: i64) -> String {
    let t = jiff::Timestamp::from_second(wall).unwrap_or_default();
    t.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(wall: i64, boot: &str, up: i64) -> Stamp {
        Stamp {
            wall,
            boot: boot.into(),
            up,
        }
    }

    #[test]
    fn the_time_of_day_does_not_matter_while_the_machine_runs() {
        let a = at(1_000_000, "a", 100);
        assert_eq!(a.until(&at(1_000_060, "a", 160)), 60);
        assert_eq!(a.until(&at(9_000_000, "a", 160)), 60);
        assert_eq!(a.until(&at(0, "a", 160)), 60);
    }

    #[test]
    fn after_a_restart_time_never_stands_still() {
        let a = at(1_000_000, "a", 100);
        assert_eq!(a.until(&at(1_000_500, "b", 20)), 500);
        // The clock of a machine without a battery begins in the past.
        assert_eq!(a.until(&at(0, "b", 20)), 20);
        assert_eq!(a.until(&at(0, "b", 4000)), 4000);
    }

    #[test]
    fn the_real_one_moves() {
        let a = System.now();
        assert!(!a.boot.is_empty() && a.up > 0 && a.wall > 1_700_000_000);
    }
}
