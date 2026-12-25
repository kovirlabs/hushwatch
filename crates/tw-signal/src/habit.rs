//! How long somebody is usually silent, and how improbable a longer silence is.
//!
//! Time is cut into slots of five minutes. In each of them somebody was seen, or
//! was not although it would have been noticed, or nothing is known. A burst
//! counts once that way, so the slots in which somebody was seen come close to a
//! Poisson process even if its events do not.
//!
//! A silence is only worth a word if both of these hold:
//!
//! - it is improbable at the usual rate for these hours of the week (Poisson);
//! - it is several times longer than the longest one that is usual. That does not
//!   rest on any model, and covers what comes in bursts.

use crate::key::{DAY_SLOTS, SLOT_MINUTES};
use crate::{Baseline, DAY, HOUR, MINUTE, SLOTS, Series, slot as hour_of_week};
use jiff::tz::TimeZone;

/// A slot, counted since 1970.
pub(crate) type Slot = i64;

pub(crate) const SLOT: i64 = SLOT_MINUTES * MINUTE;
const HOUR_SLOTS: i64 = 60 / SLOT_MINUTES;

pub(crate) fn slot_of(micros: i64) -> Slot {
    micros.div_euclid(SLOT)
}

pub(crate) fn day_of_slot(s: Slot) -> i64 {
    s.div_euclid(DAY_SLOTS)
}

/// What is known of somebody in one slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum At {
    /// Nobody was listening.
    Unknown,
    /// There was no reason to expect anything. The time stands still.
    Aside,
    Quiet,
    Seen,
}

/// The slots of one day.
pub(crate) type Slots = [At; DAY_SLOTS as usize];

pub(crate) const UNKNOWN: Slots = [At::Unknown; DAY_SLOTS as usize];

/// Most of an hour's slots in which somebody can be expected, however busy.
const SURE: f64 = 0.98;
/// A silence that was over is still told for so many days: the engine may not
/// have run when it ended.
pub(crate) const STILL_NEWS: i64 = 2;
/// Slots in which somebody could have been seen, and days with any, before the
/// habits of one who is not always there are taken for known.
const ENOUGH: u32 = 100;
const ENOUGH_DAYS: u32 = 7;

/// Of one entity, as known at the beginning of a day.
#[derive(Clone, Debug)]
pub(crate) struct Habit {
    /// The longest silence that is usual, in slots.
    pub usual: u32,
    /// Enough is known of it.
    pub learned: bool,
    /// Expected in one slot, for each hour of the week or for all alike.
    rate: Rate,
}

#[derive(Clone, Debug)]
enum Rate {
    Week(Box<[f32; SLOTS]>),
    Flat(f32),
}

fn rate(share: f64) -> f32 {
    -(1.0 - share.clamp(0.0, SURE)).ln() as f32
}

/// The highest, leaving out the highest quarter: one odd week in four changes
/// nothing, as with [`Baseline`].
pub(crate) fn highest_usual(mut v: Vec<u32>) -> u32 {
    v.sort_unstable();
    let n = v.len();
    v.get((n - n / 4).saturating_sub(1)).copied().unwrap_or(0)
}

impl Habit {
    /// What the days before `today` tell. `day` gives the slots of a day.
    /// `always` if it is expected at all times, and not only [`At::Aside`] of
    /// some. `None` if it was never seen.
    pub fn of(
        days: impl Iterator<Item = i64>,
        today: i64,
        day: impl Fn(i64) -> Slots,
        always: bool,
        zone: &TimeZone,
        burn_in_days: u32,
    ) -> Option<Habit> {
        let mut first: Option<i64> = None;
        // The longest silence of each week, by the time of its beginning.
        let mut weeks: Vec<Option<u32>> = vec![];
        let mut note = |d: i64, n: u32| {
            // What may still have to be told is no habit yet.
            if d >= today - STILL_NEWS - 1 {
                return;
            }
            let w = ((today - 1 - d) / 7).max(0) as usize;
            if weeks.len() <= w {
                weeks.resize(w + 1, None);
            }
            weeks[w] = weeks[w].max(Some(n));
        };
        let (mut run, mut since) = (0u32, 0i64);
        let (mut seen, mut quiet, mut active) = (0u32, 0u32, 0u32);
        let mut hours: Vec<Option<u64>> = vec![];
        for d in days.take_while(|d| *d < today) {
            let slots = day(d);
            if first.is_none() && !slots.contains(&At::Seen) {
                continue;
            }
            let begin = *first.get_or_insert(d);
            // Days that are missing are unknown.
            hours.resize(((d - begin) * 24) as usize, None);
            for h in slots.chunks(HOUR_SLOTS as usize) {
                let n = h.iter().filter(|s| **s == At::Seen).count() as u64;
                hours.push((!h.contains(&At::Unknown)).then_some(n));
            }
            let before = seen;
            for s in slots {
                match s {
                    At::Aside => {}
                    At::Quiet if seen == 0 => {}
                    At::Quiet => {
                        if run == 0 {
                            since = d;
                        }
                        run += 1;
                        quiet += 1;
                    }
                    At::Unknown | At::Seen => {
                        if s == At::Seen || run > 0 {
                            note(if run > 0 { since } else { d }, run);
                        }
                        run = 0;
                        seen += u32::from(s == At::Seen);
                    }
                }
            }
            active += u32::from(seen > before);
        }
        if run > 0 {
            note(since, run);
        }
        let first = first?;
        let usual = highest_usual(weeks.into_iter().flatten().collect());
        if !always {
            let share = f64::from(seen) / f64::from(seen + quiet).max(1.0);
            return Some(Habit {
                usual,
                learned: today - first >= i64::from(burn_in_days)
                    && seen + quiet >= ENOUGH
                    && active >= ENOUGH_DAYS,
                rate: Rate::Flat(rate(share)),
            });
        }
        let by_hour = Series {
            start: first * DAY,
            step: HOUR,
            values: hours,
        };
        let b = Baseline::of(&by_hour, zone, burn_in_days);
        let mut week = Box::new([0.0; SLOTS]);
        if let Some(b) = &b {
            for (r, l) in week.iter_mut().zip(&b.slots) {
                *r = rate(l.mean / HOUR_SLOTS as f64);
            }
        }
        Some(Habit {
            usual,
            learned: b.is_some_and(|b| b.settled),
            rate: Rate::Week(week),
        })
    }

    /// How often it is to be expected in a slot.
    pub fn expected(&self, s: Slot, zone: &TimeZone) -> f64 {
        f64::from(match &self.rate {
            Rate::Week(w) => w[hour_of_week(s * SLOT, zone)],
            Rate::Flat(r) => *r,
        })
    }
}

/// A silence.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Run {
    /// The slot after the one in which it was last seen, or the first one that is
    /// known.
    pub start: Slot,
    /// Slots in which it could have been seen, and was not.
    pub quiet: u32,
    /// When it was over: when it was seen again, or nothing was known any more.
    pub end: Option<Slot>,
    pub seen: bool,
}

/// The silences in a stretch of slots, in order.
pub(crate) fn runs(from: Slot, slots: &[At]) -> Vec<Run> {
    let mut out = vec![];
    let mut now: Option<Run> = None;
    let mut last = from;
    for (i, s) in slots.iter().enumerate() {
        let at = from + i as i64;
        match s {
            At::Aside => {}
            At::Quiet => {
                let new = Run {
                    start: last,
                    quiet: 0,
                    end: None,
                    seen: false,
                };
                now.get_or_insert(new).quiet += 1;
            }
            At::Seen | At::Unknown => {
                if let Some(mut r) = now.take() {
                    r.end = Some(at);
                    r.seen = *s == At::Seen;
                    out.push(r);
                }
                last = at + 1;
            }
        }
    }
    out.extend(now);
    out
}
