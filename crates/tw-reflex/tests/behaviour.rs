//! What a host's reflex does with evidence and samples.

mod common;
use common::*;
use tw_reflex::*;

const TICK: f64 = 10.0;

fn warmed(seed: u64) -> (HostReflex<1>, Rng, f64) {
    let mut r = Rng(seed);
    let mut h = host::<1>();
    let mut t = 0.0;
    for _ in 0..9000 {
        h.tick(Now(at(t)), [20.0 + r.gauss()]);
        t += TICK;
    }
    (h, r, t)
}

#[test]
fn a_burst_is_watched_within_a_minute_and_no_more() {
    for seed in 0..50 {
        let (mut h, mut r, t) = warmed(seed);
        for i in 1..=360 {
            let now = Now(at(t + f64::from(i) * TICK));
            h.tick(now, [40.0 + r.gauss()]);
            assert!(i < 6 || h.level(now) == Level::Watch, "seed {seed}");
        }
    }
}

#[test]
fn slow_drift_is_noticed_without_any_spike() {
    for seed in 0..50 {
        let (mut h, mut r, mut t) = warmed(seed);
        let mut seen = false;
        for _ in 0..120 {
            h.tick(Now(at(t)), [21.5 + r.gauss()]);
            seen |= h.level(Now(at(t))) >= Level::Watch;
            t += TICK;
        }
        assert!(seen, "seed {seed}");
    }
}

/// Anybody can pull a plug, so silence is watched and no more.
#[test]
fn silence_is_noticed_but_proves_nothing() {
    let (mut h, _, t) = warmed(1);
    let mut top = Level::Quiet;
    for i in 0..2000 {
        let now = Now(at(t + f64::from(i) * TICK));
        h.tick(now, [0.0]);
        top = top.max(h.level(now));
        assert!(i < 6 || top == Level::Watch);
    }
}

#[test]
fn calm_brings_it_down_again() {
    let (mut h, mut r, mut t) = warmed(2);
    for _ in 0..6 {
        h.tick(Now(at(t)), [40.0]);
        t += TICK;
    }
    assert_eq!(h.level(Now(at(t - TICK))), Level::Watch);
    for _ in 0..180 {
        h.tick(Now(at(t)), [20.0 + r.gauss()]);
        t += TICK;
    }
    assert_eq!(h.level(Now(at(t))), Level::Quiet);
}

/// What has drained away meanwhile is gone, also if nobody looked: the next event
/// has to reach the upper threshold again.
#[test]
fn an_old_level_does_not_help_a_weak_event() {
    let mut h = host::<1>();
    assert_eq!(hit(&mut h, 0.0, Evidence::one_way(4.0)), Level::Watch);
    assert_eq!(hit(&mut h, 1000.0, Evidence::one_way(3.0)), Level::Quiet);
    let mut h = host::<1>();
    hit(&mut h, 0.0, Evidence::exchange(20.0));
    assert_eq!(hit(&mut h, 31.0, Evidence::exchange(1.0)), Level::Act);
    assert_eq!(hit(&mut h, 600.0, Evidence::exchange(4.0)), Level::Watch);
}

/// Something new that stays is learned after `max_freeze` ticks, not before. The slow
/// detector goes on for some hours.
#[test]
fn a_change_that_stays_becomes_usual() {
    let (mut h, mut r, mut t) = warmed(5);
    let mut last = 0;
    for i in 0..10_000 {
        h.tick(Now(at(t)), [40.0 + r.gauss()]);
        let watched = h.level(Now(at(t))) == Level::Watch;
        assert!(watched || !(10..360).contains(&i), "tick {i}");
        if watched {
            last = i;
        }
        t += TICK;
    }
    assert!(last < 7200, "still at Watch at tick {last}");
}

#[test]
fn bad_numbers_do_not_spoil_a_baseline() {
    let (mut h, mut r, mut t) = warmed(3);
    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 1e200, -f64::MAX] {
        h.tick(Now(at(t)), [bad]);
        t += TICK;
    }
    assert_eq!(h.level(Now(at(t))), Level::Quiet);
    for _ in 0..6 {
        h.tick(Now(at(t)), [40.0 + r.gauss()]);
        t += TICK;
    }
    assert_eq!(h.level(Now(at(t - TICK))), Level::Watch);
}

/// The charges that `deploy/decoys` writes, with the default settings.
#[test]
fn events_of_a_decoy() {
    // A touch: Watch at once, Quiet after 208 seconds.
    let mut h = host::<1>();
    assert_eq!(hit(&mut h, 0.0, Evidence::one_way(4.0)), Level::Watch);
    assert_eq!(h.level(Now(at(207.0))), Level::Watch);
    assert_eq!(h.level(Now(at(209.0))), Level::Quiet);
    // A touch and one login attempt: Watch.
    let mut h = host::<1>();
    hit(&mut h, 0.0, Evidence::one_way(4.0));
    hit(&mut h, 1.0, Evidence::exchange(6.0));
    h.tick(Now(at(40.0)), [0.0]);
    assert_eq!(h.level(Now(at(40.0))), Level::Watch);
    // A planted name: Act when the cooldown is over, and the next tick tells it.
    let mut h = host::<1>();
    assert_eq!(hit(&mut h, 0.0, Evidence::exchange(16.0)), Level::Watch);
    h.tick(Now(at(29.0)), [0.0]);
    assert_eq!(h.level(Now(at(29.0))), Level::Watch);
    let t = h.tick(Now(at(39.0)), [0.0]).unwrap();
    assert_eq!((t.from, t.to), (Level::Watch, Level::Act));
}

#[test]
fn a_connection_counts_once() {
    let mut p = Pending::new(Now(T0), 9, 300.0, 3600 * SECOND, 1000, 4.0).unwrap();
    let now = Now(T0);
    let o = p.open(now, 1, T0, 0.5);
    assert_eq!((o.how, o.evidence.charge()), (How::Stored, 0.5));
    let o = p.open(now, 1, T0 + 900, 0.5);
    assert_eq!((o.how, o.evidence), (How::Duplicate, Evidence::NONE));
    let s = p.close(now, &1, T0, 3.0, Basis::Exchange);
    assert_eq!((s.guess, s.surprise), (Some(0.5), 2.5));
    assert_eq!((s.evidence.charge(), s.evidence.proven()), (2.5, 3.0));
    // No refund for a harmless end.
    let _ = p.open(now, 1, T0, 2.0);
    let s = p.close(now, &1, T0, 0.0, Basis::Exchange);
    assert_eq!((s.surprise, s.evidence), (-2.0, Evidence::NONE));
    // No first packet seen: in full.
    let s = p.close(now, &7, T0, 9.0, Basis::Exchange);
    assert_eq!((s.guess, s.evidence.charge()), (None, 4.0));
    // Ports used again.
    let _ = p.open(now, 1, T0, 2.0);
    assert_eq!(p.open(now, 1, T0 + SECOND, 1.0).how, How::Replaced);
    assert_eq!(p.close(now, &1, T0, 1.0, Basis::OneWay).guess, None);
    assert_eq!(
        p.close(now, &1, T0 + SECOND, 1.0, Basis::OneWay).guess,
        Some(1.0)
    );
}

#[test]
fn one_packet_stays_below_watch() {
    let worst = FirstPacket {
        new_to_host: true,
        rare_on_network: true,
        fanout: u32::MAX,
    };
    let mut h = host::<1>();
    let e = Evidence::one_way(Weights::default().score(worst));
    assert_eq!(hit(&mut h, 0.0, e), Level::Quiet);
}

#[test]
fn settings_that_cannot_work_are_refused() {
    let good = Settings::new([0.1]);
    assert!(Config::new(good.clone()).is_ok());
    let bad: [fn(&mut Settings<1>); 12] = [
        |s| s.min_std[0] = 0.0,
        |s| s.tau = 0.0,
        |s| s.tau = f64::NAN,
        |s| s.watch_off = 4.0,
        |s| s.watch_off = 0.0,
        |s| s.act_off = 10.0,
        |s| s.act_on = 3.0,
        |s| s.act_on = 21.0,
        |s| s.most = f64::INFINITY,
        |s| s.cooldown = -1.0,
        |s| s.cusum_k = 4.0,
        |s| s.fast_alpha = 1.5,
    ];
    for (i, f) in bad.iter().enumerate() {
        let mut s = good.clone();
        f(&mut s);
        assert!(Config::new(s).is_err(), "{i}");
    }
}

/// The step up to Act follows from the proofs and the time, not from who looks.
#[test]
fn act_comes_by_itself() {
    let mut h = host::<1>();
    hit(&mut h, 0.0, Evidence::exchange(16.0));
    let mut other = h.clone();
    for (secs, level) in [
        (29.9, Level::Watch),
        (30.0, Level::Act),
        (348.0, Level::Act),
        (350.0, Level::Watch),
    ] {
        assert_eq!(h.level(Now(at(secs))), level, "{secs}");
        other.tick(Now(at(secs)), [0.0]);
        assert_eq!(other.level(Now(at(secs))), level, "{secs}");
    }
    // From Watch it takes the upper threshold again, and a cooldown after Act.
    assert_eq!(hit(&mut h, 350.0, Evidence::exchange(4.0)), Level::Watch);
    assert_eq!(hit(&mut h, 351.0, Evidence::exchange(4.0)), Level::Act);
}
