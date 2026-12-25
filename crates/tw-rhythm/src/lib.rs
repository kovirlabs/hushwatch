//! Finds a rhythm in the times of events: something that comes back after about
//! the same time, with some chance in it, some beats missing and other events
//! in between.
//!
//! It reads no clock and no files, keeps nothing between two calls, and looks
//! at no more than [`MOST`] times. It knows nothing of networks.
//!
//! There are two ways to be regular, and each needs a look of its own:
//!
//! - **Bound to a clock.** Each beat has its place on a grid and misses it by
//!   some chance. However long it goes on, the grid stays, so the events add up
//!   when they are laid over each other with the right period ([`by_phase`]).
//! - **Counted from the last beat**, as a program does that sleeps between two
//!   calls. The chance adds up, so there is no grid after a while. What stays is
//!   that the gaps are alike ([`by_gaps`]).
//!
//! **How sure it is** is the `surprise`: minus the decimal logarithm of a bound
//! on the chance that events without any memory look like this, times the
//! number of places where it was looked. 6 means one in a million. For the gaps
//! this holds for events that come at any rate, also one that changes from gap to
//! gap; for the grid it holds for an even rate, and is a good guess otherwise.
//! It says nothing of whether a rhythm is good or bad.

#![forbid(unsafe_code)]

mod gaps;
mod phase;

pub use gaps::by_gaps;
pub use phase::{by_phase, power};

/// Times that are looked at, the latest ones.
pub const MOST: usize = 512;

/// Events that follow the first of a group within this time, in seconds, count
/// as one beat with it: tries that failed, or several connections for one task.
/// Each of these is tried.
const CLUSTERS: [f64; 5] = [1.0, 10.0, 60.0, 600.0, 3600.0];

/// What to look for.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Search {
    /// Periods, in seconds.
    pub shortest: f64,
    pub longest: f64,
    /// Beats below which nothing is called a rhythm.
    pub least: usize,
    /// See the description of this crate.
    pub surprise: f64,
}

impl Default for Search {
    fn default() -> Search {
        Search {
            shortest: 10.0,
            longest: 43_200.0,
            least: 6,
            surprise: 6.0,
        }
    }
}

/// Which look has found it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum By {
    Gaps,
    Phase,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Rhythm {
    pub by: By,
    /// Seconds from one beat to the next.
    pub period: f64,
    /// By gaps: how far those that count are from the period at most, as a part
    /// of it. By phase: the usual distance from the grid, the same way.
    pub spread: f64,
    /// Beats among which it was found, after groups were taken as one.
    pub beats: usize,
    /// The first and the last time that was looked at for it, microseconds.
    pub first: i64,
    pub last: i64,
    pub surprise: f64,
}

/// The clearest rhythm in `times`, which are microseconds in any order. Looks at
/// all of them and at the latest half, quarter and so on, since a rhythm may
/// have begun a short time ago.
pub fn find(times: &[i64], s: &Search) -> Option<Rhythm> {
    let mut all = times.to_vec();
    all.sort_unstable();
    all.dedup();
    let all = &all[all.len().saturating_sub(MOST)..];
    let mut parts = vec![];
    let mut n = all.len();
    while n >= s.least.max(3) {
        parts.push(&all[all.len() - n..]);
        n /= 2;
    }
    // Each part is another chance to be wrong.
    let cost = (parts.len().max(1) as f64).log10();
    let found = parts.iter().flat_map(|p| [by_gaps(p, s), by_phase(p, s)]);
    found
        .flatten()
        .map(|r| Rhythm {
            surprise: r.surprise - cost,
            ..r
        })
        .filter(|r| r.surprise >= s.surprise)
        .max_by(|a, b| a.surprise.total_cmp(&b.surprise))
}

/// The first of each group of events: any that come less than `secs` after it
/// are left out. In seconds since the first.
fn beats(sorted: &[i64], secs: f64) -> Vec<f64> {
    let mut out: Vec<f64> = vec![];
    let Some(first) = sorted.first() else {
        return out;
    };
    for t in sorted {
        let t = t.saturating_sub(*first) as f64 / 1e6;
        if out.last().is_none_or(|l| t - l >= secs) {
            out.push(t);
        }
    }
    out
}
