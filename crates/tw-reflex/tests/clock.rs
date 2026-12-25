//! Times that are wrong: in events, and by the clock.

mod common;
use common::*;
use tw_reflex::*;

const DAY: i64 = 86_400 * SECOND;

fn vote(channel: Channel) -> Evidence {
    Evidence::vote(channel, 6.0)
}

/// One event a day ahead used to drain all charge and to block every step up.
#[test]
fn an_event_from_the_future_changes_nothing_but_its_own_charge() {
    let (mut a, mut b) = (host::<1>(), host::<1>());
    hit(&mut a, 0.0, Evidence::watch(3.0));
    hit(&mut b, 0.0, Evidence::watch(3.0));
    b.event(Now(at(0.0)), at(0.0) + DAY, Evidence::watch(1.0));
    b.event(Now(at(0.0)), i64::MAX, Evidence::watch(1.0));
    assert_eq!(b.odd_times(), OddTimes { ahead: 2, old: 0 });
    for i in 1..60 {
        let t = f64::from(i) * 10.0;
        let l = hit(&mut a, t, vote(Channel::Decoy));
        assert_eq!((l, hit(&mut b, t, vote(Channel::Decoy))), (Level::Watch, l));
    }
    assert_eq!(hit(&mut b, 600.0, vote(Channel::Log)), Level::Act);
}

/// It counts once, and from now on, not from its own time.
#[test]
fn an_event_from_the_future_is_worth_no_more_than_another() {
    for ahead in [1, SECOND, 200 * SECOND, DAY, i64::MAX - T0] {
        let mut h = host::<1>();
        let t = h.event(Now(T0), T0 + ahead, Evidence::watch(5.0));
        assert!((t.unwrap().charge - 5.0).abs() < 1e-9, "{ahead}");
        // 5 is below 2 after 275 seconds.
        assert_eq!(h.level(Now(at(274.0))), Level::Watch);
        assert_eq!(h.level(Now(at(276.0))), Level::Quiet);
        // A vote stands for a day from now.
        h.event(Now(T0), T0 + ahead, Evidence::planted_login(1.0));
        assert_eq!(h.level(Now(T0 + DAY - 1)), Level::Act);
        assert_eq!(h.level(Now(T0 + DAY)), Level::Quiet);
    }
}

#[test]
fn late_evidence_counts_with_what_is_left_of_it() {
    // In order, or all at once four minutes later: the same charge.
    let (mut a, mut b) = (host::<1>(), host::<1>());
    let now = Now(at(240.0));
    let e = Evidence::watch(2.0);
    hit(&mut a, 0.0, e);
    hit(&mut a, 100.0, e);
    b.event(now, at(100.0), e);
    b.event(now, at(0.0), e);
    let want = 2.0 * (-0.8f64).exp() + 2.0 * (-140.0f64 / 300.0).exp() + 2.0;
    for h in [&mut a, &mut b] {
        let t = h.event(now, now.0, e).unwrap();
        assert_eq!(t.to, Level::Watch);
        assert!((t.charge - want).abs() < 1e-9);
    }
}

/// A sensor whose clock is a day behind is not ignored: its votes count as five
/// minutes old, and its charge is weaker.
#[test]
fn a_sensor_with_a_clock_behind_is_not_ignored() {
    let mut h = host::<1>();
    h.event(Now(T0), T0 - DAY, vote(Channel::Log));
    assert_eq!(hit(&mut h, 9.0, vote(Channel::Decoy)), Level::Act);
    assert_eq!(h.level(Now(T0 + DAY - 301 * SECOND)), Level::Act);
    assert!(h.level(Now(T0 + DAY - 300 * SECOND)) < Level::Act);
    assert_eq!(h.odd_times(), OddTimes { ahead: 0, old: 1 });
}

/// The clock was a day ahead and is put right: time goes on, and nothing waits for
/// that day to come again.
#[test]
fn a_clock_that_is_put_back() {
    let mut h = host::<1>();
    let wrong = |s: f64| at(s) + DAY;
    h.event(Now(wrong(0.0)), wrong(0.0), Evidence::planted_login(16.0));
    // At the moment itself no time passes.
    h.tick(Now(at(40.0)), [0.0]);
    assert_eq!(h.level(Now(at(40.0))), Level::Act);
    h.tick(Now(at(86_439.0)), [0.0]);
    assert_eq!(h.level(Now(at(86_439.0))), Level::Act);
    assert_eq!(h.level(Now(at(86_440.0))), Level::Quiet);
    // And the next attack is seen as fast as ever.
    hit(&mut h, 90_000.0, vote(Channel::Signature));
    assert_eq!(hit(&mut h, 90_001.0, vote(Channel::Log)), Level::Act);
}

/// Ahead by any amount: charge and votes are gone, but nothing is blocked afterwards.
#[test]
fn a_clock_that_leaps_ahead() {
    for leap in [DAY, 4000 * DAY, i64::MAX] {
        let mut h = host::<1>();
        hit(&mut h, 0.0, Evidence::planted_login(12.0));
        h.tick(Now(T0.saturating_add(leap)), [0.0]);
        assert_eq!(h.level(Now(T0.saturating_add(leap))), Level::Quiet);
        h.tick(Now(at(5.0)), [0.0]);
        hit(&mut h, 10.0, vote(Channel::Decoy));
        assert_eq!(hit(&mut h, 41.0, vote(Channel::Log)), Level::Act);
        assert_eq!(hit(&mut h, 90_000.0, Evidence::watch(0.1)), Level::Quiet);
    }
}

/// How often somebody looks, or sends what counts for nothing, changes nothing.
#[test]
fn looking_changes_nothing() {
    for seed in 0..200 {
        let mut r = Rng(seed);
        let (mut a, mut b) = (host::<1>(), host::<1>());
        let mut t = 0.0;
        for _ in 0..500 {
            t += r.unit() * 200.0;
            b.event(Now(at(t)), r.stamp(at(t)), Evidence::NONE);
            b.level(Now(at(t)));
            t += r.unit() * 200.0;
            let charge = r.unit() * 9.0;
            let e = match r.below(300) {
                0 => vote(CHANNELS[r.below(3) as usize]),
                _ => Evidence::watch(charge),
            };
            assert_eq!(hit(&mut a, t, e), hit(&mut b, t, e), "seed {seed}");
        }
    }
}

#[test]
fn guesses_expire_by_the_clock_also_after_it_was_put_back() {
    let new = || Pending::new(Now(T0), 9, 300.0, 3600 * SECOND, 1000, 4.0).unwrap();
    let mut p = new();
    let _ = p.open(Now(T0), 1, i64::MAX, 1.0);
    p.expire(Now(at(3600.0)));
    assert_eq!(p.len(), 1);
    p.expire(Now(at(3601.0)));
    assert_eq!((p.len(), p.counters().expired), (0, 1));

    let mut p = new();
    let _ = p.open(Now(T0 + DAY), 1, T0, 1.0);
    let _ = p.open(Now(T0), 2, T0, 1.0);
    p.expire(Now(at(3601.0)));
    assert!(p.is_empty(), "the first one keeps nobody waiting for a day");
}
