//! Time, and how long something stands.

use crate::Now;

/// Time that only goes forward. If the clock is put back, no time passes at that
/// moment, and it goes on from there. While that does not happen it is the clock's.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Clock {
    last: i64,
    t: i64,
}

impl Clock {
    /// More than this at once counts as this. Without it one absurd time would be
    /// the end of time.
    const STEP: i64 = 1000 * 365 * 86_400 * crate::SECOND;

    pub(crate) fn new(now: Now) -> Clock {
        let t = now.0.clamp(-(1 << 61), 1 << 61);
        Clock { last: now.0, t }
    }

    pub(crate) fn peek(&self, now: Now) -> i64 {
        let gone = now.0.saturating_sub(self.last).clamp(0, Self::STEP);
        self.t.saturating_add(gone)
    }

    pub(crate) fn go(&mut self, now: Now) -> i64 {
        self.t = self.peek(now);
        self.last = now.0;
        self.t
    }
}

/// The time for which something stands: from the first to the latest time it was seen,
/// and the hold after that. Two times and no count, on purpose.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Span {
    pub(crate) since: i64,
    pub(crate) last: i64,
}

impl Span {
    pub(crate) fn stands(&self, t: i64, hold: i64) -> bool {
        t.saturating_sub(self.last) < hold
    }

    /// Seen at `at`, which is told at `t`.
    pub(crate) fn seen(old: &mut Option<Span>, t: i64, at: i64, hold: i64) {
        let new = match old.filter(|s| s.stands(t, hold)) {
            Some(s) => Span {
                since: s.since.min(at),
                last: s.last.max(at),
            },
            None => Span {
                since: at,
                last: at,
            },
        };
        *old = Some(new);
    }
}
