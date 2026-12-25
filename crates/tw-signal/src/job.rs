//! Jobs that run at set times, such as a backup every night.
//!
//! What matters is the usual time from one run to the next, by the local clock and
//! by the day of the week of the first: so a job that rests at the weekend is
//! expected on Monday, and one that runs at two in the morning still does when the
//! clocks change.

use crate::habit::{SLOT, Slot, highest_usual};
use crate::{DAY, HOUR, SLOTS, slot as hour_of_week};
use jiff::Timestamp;
use jiff::tz::TimeZone;

/// Runs closer together than this are not a job at set times but a connection
/// that is always there. 50 minutes: hourly ones may be a little early.
const CLOSEST: i64 = 10;
/// Waits that have to be known before anything is taken for a job.
const WAITS: usize = 8;

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Job {
    /// The usual wait after a run, by the weekday of that one, in slots.
    wait: [Option<i64>; 7],
    /// How long a run takes. It is only heard of when it is over.
    pub takes: i64,
}

fn local(s: Slot, zone: &TimeZone) -> i64 {
    let t = Timestamp::from_microsecond(s * SLOT).unwrap_or_default();
    s + i64::from(zone.to_offset(t).seconds()) * 1_000_000 / SLOT
}

fn weekday(s: Slot, zone: &TimeZone) -> usize {
    hour_of_week(s * SLOT, zone) / (SLOTS / 7)
}

/// The slot at which the local clock has gone on by `wait` since `s`.
fn after(s: Slot, wait: i64, zone: &TimeZone) -> Slot {
    let to = local(s, zone) + wait;
    let near = s + wait;
    near + to - local(near, zone)
}

/// The beginnings of runs, from the slots with a beginning in order. What follows
/// within ten minutes belongs to the same run.
pub(crate) fn runs(starts: &[Slot]) -> Vec<Slot> {
    let mut out = vec![];
    let mut last = i64::MIN;
    for s in starts {
        if last == i64::MIN || s - last > 2 {
            out.push(*s);
        }
        last = *s;
    }
    out
}

impl Job {
    /// `None` if there is no regular one. `known` tells whether all of a stretch,
    /// from the first slot to the last, would have been seen.
    pub fn of(
        starts: &[Slot],
        ends: &[Slot],
        known: impl Fn(Slot, Slot) -> bool,
        spread: i64,
        zone: &TimeZone,
    ) -> Option<Job> {
        let runs = runs(starts);
        let mut waits: [Vec<i64>; 7] = Default::default();
        for w in runs.windows(2).filter(|w| known(w[0], w[1])) {
            waits[weekday(w[0], zone)].push(local(w[1], zone) - local(w[0], zone));
        }
        let all: usize = waits.iter().map(Vec::len).sum();
        let middle = |v: &[i64]| v.get(v.len() / 2).copied();
        let close = |v: &[i64], m: i64| v.iter().filter(|w| (*w - m).abs() <= spread).count();
        waits.iter_mut().for_each(|v| v.sort_unstable());
        let fit: usize = waits
            .iter()
            .filter_map(|v| Some(close(v, middle(v)?)))
            .sum();
        let mut wait = waits.each_ref().map(|v| {
            let m = middle(v)?;
            (close(v, m) >= 2 && m >= CLOSEST).then_some(m)
        });
        if all < WAITS || fit < all - all / 4 {
            return None;
        }
        // A day of the week that is hardly known yet is like the others, if these
        // are all alike and it was not different so far.
        let mut known_waits: Vec<i64> = wait.iter().flatten().copied().collect();
        known_waits.sort_unstable();
        let m = middle(&known_waits)?;
        if close(&known_waits, m) == known_waits.len() {
            for (w, v) in wait.iter_mut().zip(&waits) {
                if w.is_none() && close(v, m) == v.len() {
                    *w = Some(m);
                }
            }
        }
        let takes = runs.iter().filter_map(|s| {
            let e = ends.get(ends.partition_point(|e| e < s))?;
            u32::try_from(e - s).ok()
        });
        Some(Job {
            wait,
            takes: i64::from(highest_usual(takes.collect())),
        })
    }

    /// For people.
    pub fn text(&self) -> String {
        let hours = |w: &i64| (*w * SLOT) as f64 / HOUR as f64;
        let mut all: Vec<f64> = self.wait.iter().flatten().map(hours).collect();
        all.sort_by(f64::total_cmp);
        all.dedup();
        let all: Vec<String> = all.iter().map(|h| format!("{h:.1}")).collect();
        format!("every {} hours", all.join(" or "))
    }

    /// When the run after `last` was due that would have been seen. `None` if no
    /// day of the week tells, or it is not due until `end`.
    pub fn due(
        &self,
        last: Slot,
        end: Slot,
        late: i64,
        known: impl Fn(Slot, Slot) -> bool,
        zone: &TimeZone,
    ) -> Option<Slot> {
        let mut due = last;
        loop {
            due = after(due, self.wait[weekday(due, zone)]?, zone);
            if due + self.takes + late >= end {
                return None;
            }
            // One that ran while nobody was listening is not known, so the next
            // one has to tell.
            if known(due - late, due + self.takes + late) {
                return Some(due);
            }
        }
    }
}

/// The first slot of a day.
pub(crate) fn first_of(day: i64) -> Slot {
    day * (DAY / SLOT)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2026-06-01, a Monday.
    const MONDAY: i64 = 20_605;

    fn zone(n: &str) -> TimeZone {
        TimeZone::get(n).unwrap()
    }

    fn at(day: i64, hour: i64, minute: i64) -> Slot {
        first_of(MONDAY + day) + hour * 12 + minute / 5
    }

    fn job(starts: &[Slot], z: &TimeZone) -> Option<Job> {
        Job::of(starts, starts, |_, _| true, 3, z)
    }

    #[test]
    fn a_nightly_job_is_due_the_next_night() {
        let z = zone("UTC");
        let all: Vec<Slot> = (0..14).map(|d| at(d, 2, 5 * (d % 2))).collect();
        let j = job(&all, &z).unwrap();
        let last = all[13];
        let due = |end| j.due(last, end, 12, |_, _| true, &z);
        assert_eq!(due(at(14, 2, 55)), None, "it is not late yet");
        let d = due(at(14, 4, 0)).unwrap();
        assert!((at(14, 1, 55)..=at(14, 2, 10)).contains(&d));
    }

    #[test]
    fn a_job_that_rests_at_the_weekend_is_not_missed_on_saturday() {
        let z = zone("UTC");
        let work = (0..28).filter(|d| d % 7 < 5);
        let all: Vec<Slot> = work.map(|d| at(d, 23, 0)).collect();
        let j = job(&all, &z).unwrap();
        let last = *all.last().unwrap();
        let due = |end| j.due(last, end, 12, |_, _| true, &z);
        assert_eq!(due(at(27, 23, 55)), None);
        assert_eq!(due(at(29, 0, 30)), Some(at(28, 23, 0)));
    }

    #[test]
    fn it_follows_the_clock_on_the_wall() {
        // Berlin put the clocks back on 2026-10-25, day 146 from then.
        let z = zone("Europe/Berlin");
        let all: Vec<Slot> = (130..146).map(|d| at(d, 2, 0)).collect();
        let j = job(&all, &z).unwrap();
        let due = j.due(at(145, 2, 0), at(148, 0, 0), 12, |_, _| true, &z);
        assert_eq!(due, Some(at(146, 3, 0)), "4 o'clock by the wall both days");
    }

    #[test]
    fn what_was_not_seen_is_not_missed() {
        let z = zone("UTC");
        let all: Vec<Slot> = (0..14).map(|d| at(d, 2, 0)).collect();
        let j = job(&all, &z).unwrap();
        // Nobody listened on the night of day 14.
        let known = |a: Slot, b: Slot| b < at(14, 0, 0) || a > at(14, 12, 0);
        assert_eq!(j.due(all[13], at(15, 0, 0), 12, known, &z), None);
        let next = j.due(all[13], at(15, 4, 0), 12, known, &z);
        assert_eq!(next, Some(at(15, 2, 0)));
    }

    #[test]
    fn people_and_chatter_are_no_job() {
        let z = zone("UTC");
        // Somebody signs in some time between 8 and 10.
        let m = [
            0, 70, 25, 110, 45, 95, 10, 60, 35, 85, 5, 115, 50, 75, 20, 100,
        ];
        let all: Vec<Slot> = (0..16).map(|d| at(d, 8, m[d as usize])).collect();
        assert_eq!(job(&all, &z), None);
        // Every quarter of an hour.
        let all: Vec<Slot> = (0..2000).map(|i| at(0, 0, 15 * i)).collect();
        assert_eq!(job(&all, &z), None);
    }
}
