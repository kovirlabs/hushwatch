//! Times in microseconds since 1970 (UTC), and spans between which something
//! lies that is not known better.

use serde::Serialize;
use std::fmt;

pub const SECOND: i64 = 1_000_000;
pub const DAY: i64 = 86_400 * SECOND;

pub fn now() -> i64 {
    jiff::Timestamp::now().as_microsecond()
}

/// As it is shown, in whole seconds.
pub fn show(t: i64) -> String {
    let t = jiff::Timestamp::from_microsecond(t).unwrap_or_default();
    t.strftime("%Y-%m-%d %H:%M:%S").to_string()
}

/// As the index reads it.
pub fn iso(t: i64) -> String {
    let t = jiff::Timestamp::from_microsecond(t).unwrap_or_default();
    t.strftime("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
}

/// Not before `from` and not after `to`, in microseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    pub from: i64,
    pub to: i64,
}

impl Span {
    pub fn new(from: i64, to: i64) -> Span {
        Span { from, to }
    }

    pub fn has(&self, t: i64) -> bool {
        (self.from..=self.to).contains(&t)
    }

    /// Wider by so much on both sides.
    pub fn wider(self, by: i64) -> Span {
        Span::new(self.from.saturating_sub(by), self.to.saturating_add(by))
    }

    /// The time between something in `b` and something in this span.
    pub fn since(self, b: Span) -> Span {
        Span::new(
            self.from.saturating_sub(b.to),
            self.to.saturating_sub(b.from),
        )
    }

    /// Whole seconds, never narrower than what is known.
    pub fn secs(self) -> Secs {
        Secs {
            from: self.from.div_euclid(SECOND),
            to: -((-self.to).div_euclid(SECOND)),
        }
    }
}

/// A delay: at least `from` and at most `to` seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Secs {
    pub from: i64,
    pub to: i64,
}

impl fmt::Display for Secs {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        if self.from == self.to {
            write!(f, "{} s", self.from)
        } else {
            write!(f, "{} to {} s", self.from, self.to)
        }
    }
}
