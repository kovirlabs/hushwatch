//! Times that are wrong: in events, and by the clock.

mod common;
use common::*;
use tw_reflex::*;

const A_DAY: i64 = 86_400 * SECOND;
const HOLD: i64 = 3600 * SECOND;
const SWEEP: Evidence = Evidence::Sign(Sign::HostSweep);
const WEAK: [Evidence; 2] = [
    Evidence::Sign(Sign::Stuffing),
    Evidence::Sign(Sign::NewContact),
];

/// It stands from now on, not from its own time, and is in nobody's way.
#[test]
fn an_event_from_the_future_counts_as_now() {
    for ahead in [1, SECOND, 200 * SECOND, A_DAY, i64::MAX - T0] {
        let mut h = host();
        h.event(Now(T0), T0 + ahead, SWEEP);
        assert_eq!(h.level(Now(T0 + HOLD - 1)), Level::Watch, "{ahead}");
        assert_eq!(h.level(Now(T0 + HOLD)), Level::Quiet);
        h.event(Now(T0), T0 + ahead, Evidence::PlantedLogin);
        assert_eq!(h.level(Now(T0 + A_DAY - 1)), Level::Act);
        assert_eq!(h.level(Now(T0 + A_DAY)), Level::Quiet);
    }
    let mut h = host();
    h.event(Now(T0), T0 + A_DAY, WEAK[0]);
    h.event(Now(T0), i64::MAX, WEAK[0]);
    assert_eq!(h.odd_times(), OddTimes { ahead: 2, old: 0 });
    // Neither does it hold up what comes after it.
    assert_eq!(hit(&mut h, HOUR, WEAK[1]), Level::Quiet);
    assert_eq!(hit(&mut h, HOUR + 1.0, WEAK[0]), Level::Watch);
}

/// A sensor whose clock is a day behind is not ignored: what it says counts as five
/// minutes old.
#[test]
fn a_sensor_with_a_clock_behind_is_not_ignored() {
    let old = 300 * SECOND;
    for back in [299 * SECOND, old, old + 1, A_DAY, i64::MAX] {
        let mut h = host();
        let age = back.min(old);
        h.event(Now(T0), T0.saturating_sub(back), SWEEP);
        assert_eq!(h.level(Now(T0 + HOLD - age - 1)), Level::Watch, "{back}");
        assert_eq!(h.level(Now(T0 + HOLD - age)), Level::Quiet, "{back}");
    }
    let mut h = host();
    h.event(Now(T0), T0 - A_DAY, Evidence::Vote(Channel::Log));
    assert_eq!(hit(&mut h, 9.0, Evidence::Vote(Channel::Decoy)), Level::Act);
    assert_eq!(h.level(Now(T0 + A_DAY - old - 1)), Level::Act);
    assert_eq!(h.level(Now(T0 + A_DAY - old)), Level::Watch);
    assert_eq!(h.odd_times(), OddTimes { ahead: 0, old: 1 });
}

/// The clock was a day ahead and is put right: time goes on, and nothing waits for
/// that day to come again.
#[test]
fn a_clock_that_is_put_back() {
    for (e, hold) in [(SWEEP, HOUR), (Evidence::PlantedLogin, DAY)] {
        let mut h = host();
        let wrong = T0 + A_DAY;
        h.event(Now(wrong), wrong, e);
        let level = h.level(Now(wrong));
        // At the moment itself no time passes.
        h.look(Now(at(40.0)));
        assert_eq!(h.level(Now(at(40.0 + hold) - 1)), level);
        assert_eq!(h.level(Now(at(40.0 + hold))), Level::Quiet);
        // What it says of the times is by the clock of now.
        let s = h.standing(Now(at(50.0)))[0];
        assert_eq!((s.last, s.until), (at(40.0), at(40.0 + hold)));
    }
    let mut h = host();
    h.event(Now(T0 + A_DAY), T0, SWEEP);
    // And the next attack is seen as fast as ever.
    hit(&mut h, 90_000.0, Evidence::Vote(Channel::Signature));
    assert_eq!(
        hit(&mut h, 90_001.0, Evidence::Vote(Channel::Log)),
        Level::Act
    );
}

/// Ahead by any amount: all is over, but nothing is blocked afterwards.
#[test]
fn a_clock_that_leaps_ahead() {
    for leap in [A_DAY, 4000 * A_DAY, i64::MAX] {
        let mut h = host();
        hit(&mut h, 0.0, Evidence::PlantedLogin);
        hit(&mut h, 0.0, SWEEP);
        h.look(Now(T0.saturating_add(leap)));
        assert_eq!(h.level(Now(T0.saturating_add(leap))), Level::Quiet);
        h.look(Now(at(5.0)));
        assert_eq!(h.level(Now(at(5.0))), Level::Quiet);
        hit(&mut h, 10.0, Evidence::Vote(Channel::Decoy));
        assert_eq!(hit(&mut h, 41.0, Evidence::Vote(Channel::Log)), Level::Act);
        assert_eq!(h.level(Now(at(90_000.0))), Level::Quiet);
    }
}

/// How often somebody looks or asks makes no difference.
#[test]
fn looking_changes_nothing() {
    for seed in 0..200 {
        let mut r = Rng(seed);
        let (mut a, mut b) = (host(), host());
        let every: Vec<_> = Evidence::all().collect();
        let mut t = T0;
        for _ in 0..500 {
            t += r.below(1000 * SECOND as u64) as i64;
            b.look(Now(t));
            b.level(Now(t));
            t += r.below(1000 * SECOND as u64) as i64;
            let e = every[r.below(every.len() as u64) as usize];
            let from = r.stamp(t);
            a.event(Now(t), from, e);
            b.event(Now(t), from, e);
            assert_eq!(a.standing(Now(t)), b.standing(Now(t)), "seed {seed}");
            assert_eq!(a.level(Now(t)), b.level(Now(t)));
        }
    }
}
